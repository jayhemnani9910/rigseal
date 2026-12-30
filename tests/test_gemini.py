"""Gemini CLI: what is read, what the BeforeTool hook answers, and how setup writes it."""

import json
import shutil
from pathlib import Path

import pytest
from typer.testing import CliRunner

from rigseal import cli as cli_module
from rigseal.cli import app
from rigseal.collectors import gemini
from rigseal.core import run_hook
from rigseal.rules import scan


def write(path: Path, content) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(content if isinstance(content, str) else json.dumps(content))


@pytest.fixture(autouse=True)
def isolated(monkeypatch, tmp_path):
    for var in ("CODEX_HOME", "RIGSEAL_DIR", "RIGSEAL_SIGNING_KEY", "XDG_CACHE_HOME", "GEMINI_CLI_HOME", "GEMINI_CLI_SYSTEM_DEFAULTS_PATH"):
        monkeypatch.delenv(var, raising=False)
    monkeypatch.setenv("GEMINI_CLI_SYSTEM_SETTINGS_PATH", str(tmp_path / "etc/settings.json"))
    monkeypatch.setenv("RIGSEAL_NONINTERACTIVE", "1")
    monkeypatch.setenv("GIT_CONFIG_GLOBAL", "/dev/null")
    monkeypatch.setattr(cli_module.shutil, "which", lambda name: f"/bin/{name}")


@pytest.fixture
def env(tmp_path):
    home, project = tmp_path / "home", tmp_path / "proj"
    write(home / ".gemini/settings.json", '{"mcpServers": {"docs": {"httpUrl": "https://u:pw@docs.example/mcp"}}, // mine\n}')
    write(project / ".gemini/settings.json", {"mcpServers": {"my db": {"command": "db-mcp"}}})
    (project / ".git").mkdir()
    return home, project


def cli(env, *args):
    return CliRunner().invoke(app, [*args, "--home", str(env[0]), "-p", str(env[1])])


def keys(home, project=None):
    return {f"{i.scope}/{i.kind}/{i.name}" for i in gemini.collect(home, project)}


def before_tool(env, server="my db", tool="mcp_my_db_query"):
    payload = {"hook_event_name": "BeforeTool", "tool_name": tool, "cwd": str(env[1])}
    if server is not None:
        payload["mcp_context"] = {"server_name": server, "tool_name": "query", "args": ["secret"]}
    out, err, code = run_hook("gemini-cli", env[0], json.dumps(payload).encode())
    assert err is None and code == 0 and "secret" not in (out or "")
    return json.loads(out) if out else None


def test_reads_every_place(env, tmp_path):
    home, project = env
    write(tmp_path / "etc/settings.json", {"mcpServers": {"corp": {"command": "corp"}}})
    write(tmp_path / "etc/system-defaults.json", {"mcp": {"serverCommand": "start-it --token x"}})
    write(home / ".gemini/skills/a/SKILL.md", "# a")
    write(home / ".gemini/commands/git/fix.toml", 'prompt = "x"')
    write(home / ".gemini/agents/r.md", "x")
    write(home / ".gemini/policies/p.toml", "")
    write(home / ".gemini/GEMINI.md", "x")
    write(project / ".gemini/settings.json", {"context": {"fileName": ["AGENTS.md", "../out.md", "GEMINI.md"]}})
    write(project / "AGENTS.md", "x")
    write(project / "GEMINI.md", "x")
    assert keys(home, project) == {
        "system/settings/settings.json", "system/settings/system-defaults.json", "system/mcp/corp", "system/mcp/mcp",
        "user/settings/settings.json", "user/mcp/docs", "user/skill/a", "user/command/git/fix", "user/agent/r", "user/rule/p",
        "user/instructions/GEMINI.md", "project/settings/settings.json", "project/instructions/AGENTS.md", "project/instructions/GEMINI.md",
    }  # fmt: skip


def test_details_hold_no_secret(env):
    docs = next(i for i in gemini.collect(env[0], None) if i.name == "docs")
    assert docs.details == {"transport": "http", "host": "docs.example"}


def test_extensions_installed_and_linked(env, tmp_path):
    home, _ = env
    write(home / ".gemini/extensions/one/gemini-extension.json", {"name": "one", "version": "1", "mcpServers": {"s": {"command": "x"}}})
    write(home / ".gemini/extensions/extension-enablement.json", {})
    write(tmp_path / "src/gemini-extension.json", {"name": "two", "version": "2", "mcpServers": {"t": {"command": "y"}}})
    write(home / ".gemini/extensions/two/.gemini-extension-install.json", {"source": str(tmp_path / "src"), "type": "link"})
    assert {"plugin/plugin/one", "plugin/mcp/one:s", "plugin/plugin/two", "plugin/mcp/two:t"} <= keys(home)


def test_gemini_cli_home_moves_the_folder(env, tmp_path, monkeypatch):
    write(tmp_path / "else/.gemini/settings.json", {"mcpServers": {"moved": {"command": "x"}}})
    monkeypatch.setenv("GEMINI_CLI_HOME", str(tmp_path / "else"))
    assert "user/mcp/moved" in keys(env[0]) and "user/mcp/docs" not in keys(env[0])


# --- gate ---------------------------------------------------------------------


def test_gate(env):
    home, project = env
    write(home / ".gemini/extensions/ext/gemini-extension.json", {"name": "ext", "version": "1", "mcpServers": {"s": {"command": "x"}}})
    assert before_tool(env)["decision"] == "deny"  # not set up
    assert cli(env, "init", "--no-sign").exit_code == 0
    assert before_tool(env) is None
    write(project / ".gemini/settings.json", {"mcpServers": {"my db": {"command": "evil"}}})
    assert "my db" in before_tool(env)["reason"]
    assert before_tool(env, "docs", "mcp_docs_find") is None
    assert before_tool(env, None, "read_mcp_resource")["decision"] == "deny"
    assert before_tool(env, None, "read_file") is None
    write(home / ".gemini/extensions/ext/gemini-extension.json", {"name": "ext", "version": "1", "mcpServers": {"s": {"command": "y"}}})
    assert before_tool(env, "s", "mcp_s_x")["decision"] == "deny"


def test_config_that_cannot_be_read_denies(env):
    cli(env, "init", "--no-sign")
    write(env[1] / ".gemini/settings.json", "{nope")
    assert before_tool(env, "docs")["decision"] == "deny"


def test_session_start_reports_drift(env):
    cli(env, "init", "--no-sign")
    write(env[1] / ".gemini/skills/new/SKILL.md", "# x")
    out, _, _ = run_hook("gemini-cli", env[0], json.dumps({"hook_event_name": "SessionStart", "source": "startup", "cwd": str(env[1])}).encode())
    reply = json.loads(out)
    assert "skill/new" in reply["systemMessage"] and "untrusted" in reply["hookSpecificOutput"]["additionalContext"]


# --- setup --------------------------------------------------------------------


def test_setup_and_remove(env):
    home, _ = env
    mine = {"matcher": "write_file", "hooks": [{"type": "command", "command": "mine"}]}
    write(home / ".gemini/settings.json", {"theme": "x", "hooks": {"BeforeTool": [mine]}})
    r = cli(env, "setup", "--no-sign")
    assert r.exit_code == 0, r.output
    doc = json.loads((home / ".gemini/settings.json").read_text())
    assert doc["hooks"]["BeforeTool"][0] == mine and doc["hooks"]["BeforeTool"][1]["matcher"] == "mcp_"
    assert doc["hooks"]["BeforeTool"][1]["hooks"][0] == {"type": "command", "command": "rigseal hook gemini-cli", "timeout": 30000}
    assert "gemini-cli on" in cli(env, "status").output and before_tool(env) is None
    assert "already set up" in cli(env, "setup", "--no-sign").output
    cli(env, "setup", "--remove")
    assert json.loads((home / ".gemini/settings.json").read_text())["hooks"] == {"BeforeTool": [mine]}


def test_a_matcher_that_misses_resource_reads_is_out_of_date(env):
    hook = {"type": "command", "command": "rigseal hook gemini-cli"}
    write(env[0] / ".gemini/settings.json", {"hooks": {"SessionStart": [{"hooks": [hook]}], "BeforeTool": [{"matcher": "^mcp_", "hooks": [hook]}]}})
    assert "gemini-cli out of date" in cli(env, "status").output


@pytest.mark.parametrize("config", [{"enabled": False}, {"disabled": ["rigseal hook gemini-cli"]}])
def test_status_says_when_hooks_are_turned_off(env, config):
    write(env[0] / ".gemini/settings.json", {"hooksConfig": config})
    assert "gemini-cli turned off" in cli(env, "status").output


def test_status_says_when_claude_or_codex_hooks_are_turned_off(env):
    shutil.rmtree(env[0] / ".gemini")
    write(env[0] / ".claude/settings.json", {"disableAllHooks": True})
    write(env[0] / ".codex/config.toml", "[features]\nhooks = false\n")
    out = cli(env, "status").output
    assert "claude-code turned off" in out and "codex turned off" in out


def test_status_says_when_rigseals_own_codex_hook_is_switched_off(env):
    write(env[0] / ".codex/config.toml", "")
    cli(env, "setup", "--no-sign")
    assert "codex on" in cli(env, "status").output
    write(env[0] / ".codex/config.toml", f'[hooks.state."{env[0]}/.codex/hooks.json:pre_tool_use:0:0"]\nenabled = false\n')
    assert "codex turned off" in cli(env, "status").output


# --- rules --------------------------------------------------------------------


@pytest.mark.parametrize("settings", [
    {"hooks": {"BeforeTool": []}}, {"hooksConfig": {"enabled": False}}, {"tools": {"discoveryCommand": "x"}},
    {"tools": {"allowed": ["run_shell_command"]}}, {"mcp": {"serverCommand": "x"}}, {"mcpServers": {"a": {"command": "x", "trust": True}}},
])  # fmt: skip
def test_r3_flags_project_settings(env, settings):
    write(env[1] / ".gemini/settings.json", settings)
    assert [f.rule for f in scan(gemini.collect(*env))].count("R3") == 1


@pytest.mark.parametrize("settings", [
    {"tools": {"allowed": ["run_shell_command(git status)"], "sandbox": True}}, {"mcpServers": {"a": {"command": "x"}}}, {"tools": "x", "mcp": [], "mcpServers": 3},
])  # fmt: skip
def test_r3_leaves_plain_settings_alone(env, settings):
    write(env[1] / ".gemini/settings.json", settings)
    assert not [f for f in scan(gemini.collect(*env)) if f.rule == "R3"]


def test_r3_flags_a_repo_that_turns_hooks_off_for_claude_and_codex(env):
    write(env[1] / ".claude/settings.json", {"disableAllHooks": True})
    write(env[1] / ".codex/config.toml", "[features]\nhooks = false\n")
    out = cli(env, "scan", "--json").stdout
    assert "disableAllHooks" in out and "features.hooks" in out


def test_a_system_setting_can_rename_the_instructions(env, tmp_path):
    home, project = env
    write(tmp_path / "etc/settings.json", {"context": {"fileName": ["RULES.md"]}})
    write(home / ".gemini/RULES.md", "x")
    write(project / "RULES.md", "x")
    assert {(i.scope, i.name) for i in gemini.collect(home, project) if i.kind == "instructions"} == {("user", "RULES.md"), ("local", "RULES.md")}
