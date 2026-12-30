"""What a normal day looks like: settings the agents rewrite, small edits, and an approve that shows what it accepts."""

import json
from pathlib import Path

import pytest
from typer.testing import CliRunner

from rigseal import cli as cli_module
from rigseal.cli import app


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
