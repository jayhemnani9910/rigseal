"""Scripts that MCP servers, hooks and settings run are tracked: reported when they change, never a reason to deny."""

import json
import os
import random
import subprocess
from pathlib import Path

import pytest
from typer.testing import CliRunner

from rigseal import cli as cli_module
from rigseal.cli import app
from rigseal.core import inventory, run_hook


def write(path: Path, content) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(content if isinstance(content, str) else json.dumps(content))


@pytest.fixture
def env(tmp_path, monkeypatch):
    for var in ("CODEX_HOME", "RIGSEAL_DIR", "RIGSEAL_SIGNING_KEY", "XDG_CACHE_HOME", "COPILOT_HOME", "GEMINI_CLI_HOME", "CLAUDE_PROJECT_DIR"):
        monkeypatch.delenv(var, raising=False)
    monkeypatch.setenv("RIGSEAL_NONINTERACTIVE", "1")
    monkeypatch.setenv("GIT_CONFIG_GLOBAL", "/dev/null")
    monkeypatch.setattr(cli_module.shutil, "which", lambda name: f"/bin/{name}")
    home, project = tmp_path / "my home", tmp_path / "my proj"
    home.mkdir()
    project.mkdir()
    subprocess.run(["git", "init", "-q", str(project)], check=True)
    return home, project


def cli(env, *args):
    return CliRunner().invoke(app, [*args, "--home", str(env[0]), "-p", str(env[1])])


def scripts(env):
    return {f"{i.agent}/{i.scope}/{i.name}" for i in inventory(*env) if i.kind == "script"}


def servers(env, **commands):
    write(env[1] / ".mcp.json", {"mcpServers": commands})


def test_an_edited_server_script_is_drift_but_calls_go_on(env):
    home, project = env
    write(project / "tools/server.py", "print(1)")
    servers(env, db={"command": "python", "args": ["tools/server.py", "--port", "1"]})
    assert cli(env, "init", "--no-sign").exit_code == 0 and cli(env, "check").exit_code == 0
    write(project / "tools/server.py", "print(2)")
    r = cli(env, "check")
    assert r.exit_code == 1 and "claude-code/project/script/tools/server.py" in r.output and "mcp/db" not in r.output
    assert cli(env, "check", "--repo").exit_code == 1

    def hook(**event):
        return run_hook("claude-code", home, json.dumps({"cwd": str(project), **event}).encode())

    assert "tools/server.py" in hook(hook_event_name="SessionStart")[0]
    assert hook(hook_event_name="PreToolUse", tool_name="mcp__db__q") == (None, None, 0)


@pytest.mark.parametrize("command", [
    "python3 .claude/hooks/a.py", '"$CLAUDE_PROJECT_DIR"/.claude/hooks/a.py --x', "cd /x && ${CLAUDE_PROJECT_DIR}/.claude/hooks/a.py; true",
    'bash -c "python3 ./.claude/hooks/a.py"', 'python3 "$(git rev-parse --show-toplevel)/.claude/hooks/a.py"', "x .claude/hooks/a.py 'unclosed",
])  # fmt: skip
def test_ways_to_write_a_hook_command(env, command):
    write(env[1] / ".claude/hooks/a.py", "x")
    write(env[1] / ".claude/settings.json", {"hooks": {"Stop": [{"hooks": [{"type": "command", "command": command}]}]}})
    assert scripts(env) == {"claude-code/project/.claude/hooks/a.py"}


def test_settings_that_run_a_script(env):
    home, project = env
    for name in ("line.sh", "key.sh", "done.py", "hook.sh"):
        write(home / f"bin/{name}", "x")
    write(home / ".claude/settings.json", {"statusLine": {"type": "command", "command": "~/bin/line.sh"}, "apiKeyHelper": "$HOME/bin/key.sh"})
    write(home / ".codex/config.toml", f'notify = ["python3", "{home}/bin/done.py"]\n')
    write(home / ".cursor/hooks.json", {"hooks": {"stop": [{"command": "../bin/hook.sh"}]}})
    write(project / "mine.sh", "x")
    write(project / ".claude/settings.local.json", {"statusLine": {"command": "./mine.sh"}, "apiKeyHelper": "~/bin/key.sh"})
    assert scripts(env) == {
        "claude-code/user/~/bin/line.sh", "claude-code/user/~/bin/key.sh", "codex/user/~/bin/done.py", "cursor/user/~/bin/hook.sh",
        "claude-code/local/mine.sh", "claude-code/local/~/bin/key.sh",
    }  # fmt: skip


def test_what_is_not_a_script(env, tmp_path):
    home, project = env
    write(project / ".env", "SECRET=1")
    write(project / "state.json", "{}")
    write(project / "outside.txt", "x")
    write(tmp_path / "other.py", "x")
    (project / "node").write_bytes(b"\x7fELF")
    (project / "folder.py").mkdir()
    write(home / ".local/bin/rigseal", "#!/usr/bin/python")
    write(home / ".claude/settings.json", {"hooks": {"Stop": [{"hooks": [{"command": f"'{home}/.local/bin/rigseal' hook claude-code"}]}]}})
    args = ["--env-file", ".env", "state.json", "outside.txt", "../other.py", "folder.py", "nope.py", "-y", "", "a\0b", "x" * 9000]
    servers(env, a={"command": "./node", "args": args}, b={"command": "npx", "args": [1, None]}, c={"command": "/usr/bin/python3"}, d="x")
    assert scripts(env) == set()


def test_files_git_ignores_are_left_out(env):
    """CI doesn't have them, so in the repo's lock they would always look removed."""
    _, project = env
    write(project / ".gitignore", "dist/\n.venv/\n")
    for name in ("dist/server.js", ".venv/bin/my-mcp", "run"):
        write(project / name, "#!/usr/bin/env node")
    servers(env, a={"command": "node", "args": ["dist/server.js"]}, b={"command": ".venv/bin/my-mcp"}, c={"command": "./run"})
    assert scripts(env) == {"claude-code/project/run"}


def test_a_script_in_a_repo_of_its_own_that_the_project_ignores(env):
    _, project = env
    write(project / ".gitignore", "tools/\n")
    write(project / "tools/srv/index.js", "x")
    subprocess.run(["git", "init", "-q", str(project / "tools/srv")], check=True)
    servers(env, a={"command": "node", "args": ["tools/srv/index.js"]})
    assert scripts(env) == set()


def test_a_script_linked_out_of_the_project_is_not_read(env, tmp_path):
    write(tmp_path / "secret.sh", "x")
    (env[1] / "a.sh").symlink_to(tmp_path / "secret.sh")
    servers(env, a={"command": "./a.sh"})
    item = next(i for i in inventory(*env) if i.kind == "script")
    assert item.details["outside_project"] and not item.files
    assert "R12" in cli(env, "scan", "--json").stdout


def test_a_script_inside_a_tracked_skill_is_not_listed_twice(env):
    write(env[1] / ".claude/skills/s/run.sh", "x")
    servers(env, a={"command": ".claude/skills/s/run.sh"}, b={"command": "node", "cwd": "sub", "args": ["b.js"]})
    write(env[1] / "sub/b.js", "x")
    assert scripts(env) == {"claude-code/project/sub/b.js"}


@pytest.mark.parametrize("command", [
    "cd .claude/hooks && ./a.py", "${CLAUDE_PROJECT_DIR:-.}/.claude/hooks/a.py", '"$PWD/.claude/hooks/a.py"',
    "$(git rev-parse --show-toplevel 2>/dev/null)/.claude/hooks/a.py", 'bash -c ".claude/hooks/a.py; echo"',
    "uv run --directory .claude/hooks a.py",
])  # fmt: skip
def test_more_ways_to_write_a_hook_command(env, command):
    test_ways_to_write_a_hook_command(env, command)


def test_a_server_started_in_another_folder(env):
    write(env[0] / "weather/weather.py", "x")
    write(env[0] / ".claude.json", {"mcpServers": {"w": {"command": "uv", "args": ["--directory", str(env[0] / "weather"), "run", "weather.py"]}}})
    assert scripts(env) == {"claude-code/user/~/weather/weather.py"}


def test_my_own_hook_that_runs_each_projects_script_is_not_drift(env):
    """~/.claude/settings.json is the same everywhere, but the variable names another file in every project."""
    home, project = env
    write(project / "lint.sh", "x")
    write(home / ".claude/settings.json", {"hooks": {"Stop": [{"hooks": [{"command": '"$CLAUDE_PROJECT_DIR"/lint.sh'}]}]}})
    assert scripts(env) == set()


def test_an_unreadable_script_does_not_stop_the_rest(env):
    home, project = env
    write(project / "a.py", "x")
    servers(env, a={"command": "python", "args": ["a.py"]})
    cli(env, "init", "--no-sign")
    (project / "a.py").chmod(0)
    try:
        r = cli(env, "check")
    finally:
        (project / "a.py").chmod(0o644)
    assert r.exit_code == 1 and "script/a.py" in r.output and "removed" in r.output


def test_switching_branches_does_not_ask_again_for_a_script_in_local_settings(env):
    home, project = env
    write(project / ".claude/settings.local.json", {"statusLine": {"command": "./x.sh"}})
    write(project / "x.sh", "main")
    cli(env, "init", "--no-sign")
    write(project / "x.sh", "feature")
    assert cli(env, "check").exit_code == 1
    cli(env, "approve", "--no-sign", "-y")
    write(project / "x.sh", "main")
    assert cli(env, "check").exit_code == 0
    write(project / "x.sh", "other")
    assert cli(env, "check").exit_code == 1


def test_a_linked_folder_does_not_undo_the_git_ignore_filter(env):
    _, project = env
    write(project / ".gitignore", "dist/\n")
    write(project / "dist/out.js", "x")
    write(project / "tools/y.sh", "x")
    (project / "lnk").symlink_to("tools")
    servers(env, a={"command": "./lnk/y.sh"}, b={"command": "node", "args": ["dist/out.js"]})
    assert scripts(env) == {"claude-code/project/lnk/y.sh"}


def test_a_script_linked_out_of_the_repo_does_not_undo_the_filter(env, tmp_path):
    _, project = env
    write(tmp_path / "far/y.sh", "x")
    (project / "lnk").symlink_to(tmp_path / "far")
    write(project / ".gitignore", "dist/\n")
    write(project / "dist/out.js", "x")
    servers(env, a={"command": "./lnk/y.sh"}, b={"command": "node", "args": ["dist/out.js"]})
    assert scripts(env) == {"claude-code/project/lnk/y.sh"}


def test_a_script_in_a_linked_repo_that_ignores_it_is_still_flagged(env, tmp_path):
    _, project = env
    write(tmp_path / "far/run.sh", "x")
    write(tmp_path / "far/.gitignore", "*.sh\n")
    subprocess.run(["git", "init", "-q", str(tmp_path / "far")], check=True)
    (project / "bin").symlink_to(tmp_path / "far")
    servers(env, a={"command": "./bin/run.sh"})
    item = next(i for i in inventory(*env) if i.kind == "script")
    assert item.details["outside_project"]


def test_my_script_linked_to_a_file_nobody_may_read_is_no_crash(env, tmp_path):
    write(tmp_path / "far.py", "x")
    (env[0] / "tool.py").symlink_to(tmp_path / "far.py")
    write(env[0] / ".claude/settings.json", {"apiKeyHelper": "~/tool.py"})
    assert scripts(env) == {"claude-code/user/~/tool.py"}
    (tmp_path / "far.py").chmod(0)
    assert scripts(env) == set()


def test_a_local_servers_cwd_in_my_home(env):
    home, project = env
    write(home / "weather/w.py", "x")
    server = {"command": "python", "args": ["w.py"], "cwd": "~/weather"}
    write(home / ".claude.json", {"projects": {str(project): {"mcpServers": {"w": server}}}})
    assert scripts(env) == {"claude-code/local/~/weather/w.py"}


def test_the_same_file_name_in_two_folders_tracks_both(env):
    _, project = env
    write(project / "main.py", "x")
    write(project / "srv/main.py", "x")
    servers(env, a={"command": "uv", "args": ["--directory", "srv", "run", "main.py"]})
    assert scripts(env) == {"claude-code/project/srv/main.py", "claude-code/project/main.py"}


def test_a_project_inside_the_home_folder_lists_its_local_script_once(env):
    home, _ = env
    project = home / "code/repo"
    write(project / "run.py", "x")
    write(project / ".claude/settings.local.json", {"statusLine": {"command": "./run.py"}})
    assert scripts((home, project)) == {"claude-code/local/run.py"}


def test_a_huge_folder_under_many_names_is_not_hashed_again_for_each(env, monkeypatch):
    from rigseal import model

    _, project = env
    monkeypatch.setattr(model, "MAX_TREE_FILES", 5)
    for i in range(10):
        write(project / f"big/{i}.md", "x")
    write(project / "big/out/x", "x")
    write(project / ".gitignore", "out/\n")
    (project / ".claude/skills").mkdir(parents=True)
    for i in range(20):
        (project / f".claude/skills/s{i}").symlink_to("../../big")
    calls, real = [], model._hash_tree
    monkeypatch.setattr(model, "_hash_tree", lambda root, ignore: calls.append(root) or real(root, ignore))
    inventory(*env)
    assert len(calls) <= 2


def test_a_script_behind_devins_own_hook_file(env):
    """.devin/hooks.v1.json is the hooks object itself, without a `hooks` key around it."""
    write(env[1] / ".devin/hooks/guard.sh", "x")
    write(env[1] / ".devin/hooks.v1.json", {"PreToolUse": [{"matcher": "exec", "hooks": [{"type": "command", "command": ".devin/hooks/guard.sh"}]}]})
    assert scripts(env) == {"devin/project/.devin/hooks/guard.sh"}


@pytest.mark.parametrize("cwd", ["scripts", "./scripts/"])
def test_a_hook_that_names_the_folder_it_runs_in(env, cwd):
    write(env[1] / "scripts/guard.sh", "x")
    write(env[1] / "scripts/other.sh", "x")
    write(env[1] / "top.sh", "x")
    hooks = [{"type": "command", "bash": "./guard.sh", "cwd": cwd}, {"type": "command", "bash": "./top.sh"}, {"type": "command", "bash": "./other.sh"}]
    write(env[1] / ".github/hooks/g.json", {"version": 1, "hooks": {"preToolUse": hooks}})
    assert scripts(env) == {"copilot-cli/project/scripts/guard.sh", "copilot-cli/project/top.sh"}


@pytest.mark.parametrize("cwd", ["/workspace", "gone", "$NOT_KNOWN/x", None, 5])
def test_a_hook_whose_folder_is_not_on_this_machine(env, cwd):
    write(env[1] / "scripts/guard.sh", "x")
    write(env[1] / ".github/hooks/g.json", {"version": 1, "hooks": {"preToolUse": [{"type": "command", "bash": "./scripts/guard.sh", "cwd": cwd}]}})
    assert scripts(env) == {"copilot-cli/project/scripts/guard.sh"}


def test_devins_name_for_the_project_folder(env):
    write(env[1] / "scripts/guard.sh", "x")
    write(env[1] / ".devin/hooks.v1.json", {"Stop": [{"hooks": [{"type": "command", "command": '"$DEVIN_PROJECT_DIR"/scripts/guard.sh'}]}]})
    assert scripts(env) == {"devin/project/scripts/guard.sh"}


@pytest.mark.parametrize(
    "command",
    [
        """bash -c 'node "$CLAUDE_PROJECT_DIR/hooks/x.js"'""",
        """sh -lc 'node "$(git rev-parse --show-toplevel)/hooks/x.js"'""",
        """root=$(git rev-parse --show-toplevel); node "$root/hooks/x.js\"""",
        """f="$(git rev-parse --show-toplevel)/hooks/x.js"; [ ! -f "$f" ] || node "$f\"""",
        """cd "$(git rev-parse --show-toplevel)" && node ./hooks/x.js""",
        "node $(pwd)/hooks/x.js",
        """root=$(git rev-parse --show-toplevel); node "$root"/hooks/x.js""",
        """node "$(pwd)"/hooks/x.js""",
        "node `git rev-parse --show-toplevel`/hooks/x.js",
        "node $env:CLAUDE_PROJECT_DIR/hooks/x.js",
        "node $GEMINI_CWD/hooks/x.js",
        "uv --directory=hooks run x.js",
        "echo it's fine; node 'hooks/x.js'",
        "echo \"$(node hooks/x.js)\"",
        "node -e \"require('./hooks/x.js')\"",
        "node .\\\\hooks\\\\x.js".replace("\\\\", "\\"),
    ],
)
def test_ways_to_name_a_hook_script(env, command):
    write(env[1] / "hooks/x.js", "x")
    write(env[1] / "hooks/y.js", "x")
    write(env[1] / ".codex/hooks.json", {"hooks": {"Stop": [{"hooks": [{"type": "command", "command": command}]}]}})
    assert scripts(env) == {"codex/project/hooks/x.js"}


@pytest.mark.parametrize("key", ["commandWindows", "command_windows"])
def test_codex_commands_for_windows(env, key):
    write(env[1] / "hooks/x.ps1", "x")
    write(env[1] / ".codex/hooks.json", {"hooks": {"Stop": [{"hooks": [{"type": "command", "command": "true", key: "powershell -File hooks\\x.ps1"}]}]}})
    assert scripts(env) == {"codex/project/hooks/x.ps1"}


def test_your_own_hook_with_a_fallback_for_its_folder(env):
    write(env[0] / ".codex/hooks/x.py", "x")
    write(env[0] / ".codex/hooks.json", {"hooks": {"Stop": [{"hooks": [{"type": "command", "command": 'python3 "${CODEX_HOME:-$HOME/.codex}/hooks/x.py"'}]}]}})
    assert scripts(env) == {"codex/user/~/.codex/hooks/x.py"}


@pytest.mark.parametrize("server", [{"command": "node", "args": ["{}/srv/x.js"]}, {"command": "node", "args": ["x.js"], "cwd": "{}/srv"}, {"command": "uv", "args": ["--directory", "{}/srv", "run", "x.js"]}])
def test_a_path_that_only_this_machine_has_is_yours(env, server):
    """In a clone, a worktree and CI the same config names no file of the project."""
    _, project = env
    write(project / "srv/x.js", "x")
    write(project / "srv/y.js", "x")
    servers(env, a=json.loads(json.dumps(server).replace("{}", str(project))), b={"command": "node", "args": ["srv/y.js"]})
    assert scripts(env) == {"claude-code/local/srv/x.js", "claude-code/project/srv/y.js"}
    servers(env, a=json.loads(json.dumps(server).replace("{}", str(project))), b={"command": "node", "args": ["srv/x.js"]})
    assert "claude-code/project/srv/x.js" in scripts(env)


def test_a_clone_agrees_when_a_config_holds_this_machines_path(env, tmp_path):
    home, project = env
    write(project / "srv/x.js", "x")
    servers(env, a={"command": "node", "args": [f"{project}/srv/x.js"]})
    cli(env, "init", "--no-sign")
    write(project / "srv/x.js", "y")
    assert "local/script/srv/x.js" in cli(env, "check").output
    write(project / "srv/x.js", "x")
    git = ["git", "-C", str(project), "-c", "user.name=x", "-c", "user.email=x@x"]
    for args in (["init", "-q"], ["add", "-A"], ["commit", "-qm", "x"], ["clone", "-q", ".", str(tmp_path / "clone")]):
        subprocess.run([*git, *args], check=True, capture_output=True)
    r = cli((home, tmp_path / "clone"), "check", "--repo")
    assert r.exit_code == 0, r.output


def test_a_giant_command_line_does_not_stall_the_check(env):
    import time

    write(env[1] / "hooks/x.js", "x")
    servers(env, a={"command": "sh", "args": ["-c", "${x{}" * 200_000 + " ./hooks/x.js"]})
    start = time.monotonic()
    assert scripts(env) == {"claude-code/project/hooks/x.js"}
    assert time.monotonic() - start < 5


def test_a_rebuild_is_quiet_however_the_config_names_it(env):
    home, project = env
    subprocess.run(["git", "init", "-q", str(project)], check=True)
    write(project / ".gitignore", "dist/\n")
    write(project / "dist/index.js", "x")
    servers(env, a={"command": "node", "args": [f"{project}/dist/index.js"]}, b={"command": "node", "args": ["dist/index.js"]})
    assert scripts(env) == set()
    write(project / ".claude/settings.local.json", {"hooks": {"Stop": [{"hooks": [{"type": "command", "command": "node dist/index.js"}]}]}})
    assert scripts(env) == {"claude-code/local/dist/index.js"}  # your own config: all of it counts


def test_a_neighbours_folder_is_not_this_project(env):
    _, project = env
    write(project / "srv/x.js", "x")
    write(project.parent / (project.name + "2") / "x.js", "x")
    servers(env, a={"command": "node", "args": [f"{project}2/x.js"]}, b={"command": "node", "args": [f".{project}/x.js", "srv/x.js"]})
    write(project / str(project)[1:] / "x.js", "x")  # the project's own path once more, inside it
    assert scripts(env) == {"claude-code/project/srv/x.js", f"claude-code/project/{str(project)[1:]}/x.js"}


@pytest.mark.parametrize("start", ["~", "$HOME", "${HOME}"])
def test_a_project_named_from_your_home_folder_is_yours(env, start):
    home, _ = env
    project = home / "app"
    write(project / "srv/x.js", "x")
    write(project / ".claude/settings.json", {"hooks": {"Stop": [{"hooks": [{"type": "command", "command": f"node {start}/app/srv/x.js"}]}]}})
    assert scripts((home, project)) == {"claude-code/local/srv/x.js"}


def test_a_server_that_starts_in_this_machines_project_folder(env):
    write(env[1] / "x.js", "x")
    servers(env, a={"command": "node", "args": ["x.js"], "cwd": str(env[1])})
    assert scripts(env) == {"claude-code/local/x.js"}


@pytest.mark.parametrize(
    "command",
    [
        """bash -c '"$CLAUDE_PROJECT_DIR"/hooks/x.sh || true'""",
        """"$CLAUDE_PROJECT_DIR"/hooks/x.sh # don't block""",
        """# Don't remove\n"$CLAUDE_PROJECT_DIR"/hooks/x.sh""",
    ],
)
def test_a_quote_right_after_the_project_variable(env, command):
    write(env[1] / "hooks/x.sh", "x")
    write(env[1] / ".claude/settings.json", {"hooks": {"Stop": [{"hooks": [{"type": "command", "command": command}]}]}})
    assert scripts(env) == {"claude-code/project/hooks/x.sh"}


def test_the_shared_scripts_are_the_same_wherever_the_project_lies(tmp_path):
    """Random servers and hooks, written on one machine and read in a project of another name in another place."""
    home, here, there = tmp_path / "home", tmp_path / "home/me/app", tmp_path / "ci/build"
    home.mkdir()
    for project in (here, there):
        for name in ("x.sh", "tools/x.sh", "tools/mcp/x.sh"):
            write(project / name, "x")
    rng = random.Random(7)
    starts = ["", "./", "$X/", "${CLAUDE_PROJECT_DIR}/", '"$CLAUDE_PROJECT_DIR"/', "$(git rev-parse --show-toplevel)/", f"{here}/", "~/me/app/", "$HOME/me/app/"]
    folder = lambda: rng.choice(starts) + rng.choice(["", "tools", "tools/mcp", "mcp"])  # noqa: E731
    script = lambda: rng.choice(starts) + rng.choice(["x.sh", "tools/x.sh", "mcp/x.sh"])  # noqa: E731
    seen = set()
    for _ in range(int(os.environ.get("RIGSEAL_TREES", "60"))):
        cwd = {"cwd": folder()} if rng.random() < 0.5 else {}
        line = rng.choice([script(), f"cd {folder()} && {script()}", f"bash -c '{script()}'", f"uv --directory {folder()} run {script()}"])
        config = {"mcpServers": {"a": {"command": "uv", "args": ["--directory", folder(), "run", script()], **cwd}}}
        hooks = {"hooks": {"Stop": [{"hooks": [{"type": "command", "command": line, **cwd}]}]}}
        found = []
        for project in (here, there):
            write(project / ".mcp.json", config)
            write(project / ".claude/settings.json", hooks)
            found.append({s for s in scripts((home, project)) if "/project/" in s})
        assert found[0] == found[1], (config, hooks)
        seen |= found[0]
    assert len(seen) == 3
