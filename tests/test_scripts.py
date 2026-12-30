"""Scripts that MCP servers, hooks and settings run are tracked: reported when they change, never a reason to deny."""

import json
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
