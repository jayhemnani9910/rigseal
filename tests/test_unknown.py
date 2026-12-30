"""MCP servers that are in no config file rigseal reads: a warning by default, denied when ~/.rigseal/settings.json says so."""

import json
import re
from pathlib import Path

import pytest
from typer.testing import CliRunner

from rigseal.cli import app
from rigseal.core import run_hook

NEW = {
    "claude-code": {"hook_event_name": "PreToolUse", "tool_name": "mcp__claude_ai_Mail__send", "mcp_server": {"name": "claude.ai Mail"}},
    "codex": {"hook_event_name": "PreToolUse", "tool_name": "mcp__mail__send"},
    "gemini-cli": {"hook_event_name": "BeforeTool", "tool_name": "mcp_mail_send", "mcp_context": {"server_name": "mail"}},
    "copilot": {"hook_event_name": "PreToolUse", "tool_name": "mail-send"},
    "cursor": {"hook_event_name": "beforeMCPExecution", "tool_name": "send", "mcp_server_name": "mail"},
}
KNOWN = {
    "claude-code": {"hook_event_name": "PreToolUse", "tool_name": "mcp__db__q"},
    "codex": {"hook_event_name": "PreToolUse", "tool_name": "mcp__db__q"},
    "gemini-cli": {"hook_event_name": "BeforeTool", "tool_name": "mcp_db_q", "mcp_context": {"server_name": "db"}},
    "copilot": {"hook_event_name": "PreToolUse", "tool_name": "db-q"},
    "cursor": {"hook_event_name": "beforeMCPExecution", "tool_name": "q", "mcp_server_name": "db"},
}
AGENTS = sorted(NEW)
NAMES = {"claude-code": "claude.ai Mail"}


@pytest.fixture
def env(tmp_path, monkeypatch):
    for var in ("CODEX_HOME", "RIGSEAL_DIR", "XDG_CACHE_HOME", "CLAUDE_CONFIG_DIR", "GEMINI_CLI_HOME", "COPILOT_HOME"):
        monkeypatch.delenv(var, raising=False)
    monkeypatch.setenv("RIGSEAL_NONINTERACTIVE", "1")
    home, project = tmp_path / "home", tmp_path / "proj"
    servers = json.dumps({"mcpServers": {"db": {"command": "db-mcp"}}})
    for path, text in (
        (home / ".codex/config.toml", '[mcp_servers.db]\ncommand = "db-mcp"\n'),
        (project / ".mcp.json", servers), (project / ".cursor/mcp.json", servers), (project / ".gemini/settings.json", servers),
    ):  # fmt: skip
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(text)
    r = CliRunner().invoke(app, ["init", "--no-sign", "--home", str(home), "-p", str(project)])
    assert r.exit_code == 0, r.output
    return home, project


def ask(env, agent, payload) -> tuple[bool, str]:
    """(denied, what the hook said)"""
    out, err, code = run_hook(agent, env[0], json.dumps({"cwd": str(env[1]), **payload}).encode())
    said = (out or "") + (err or "")
    return code == 2 or '"deny"' in said, said


def allow(env, value) -> Path:
    path = env[0] / ".rigseal/settings.json"
    path.write_text(json.dumps({"unknown_servers": value}))
    return path


@pytest.mark.parametrize("agent", AGENTS)
def test_an_unknown_server_is_a_warning_once_a_day(env, agent):
    denied, said = ask(env, agent, NEW[agent])
    name = {"claude-code": "claude.ai Mail", "copilot": "mail-send"}.get(agent, "mail")
    assert not denied and f'\\"{name}\\"' in said and "settings.json" in said and "unknown_servers" in said
    assert (agent == "cursor") == ('"allow"' in said)  # nowhere else may a warning skip the agent's own question
    assert "unknown_servers" not in ask(env, agent, NEW[agent])[1]
    assert ask(env, agent, KNOWN[agent]) == (False, '{"permission": "allow"}' if agent == "cursor" else "")


@pytest.mark.parametrize("agent", AGENTS)
def test_the_setting_denies_unknown_servers_every_time(env, agent):
    path = allow(env, "deny")
    for _ in range(2):
        denied, said = ask(env, agent, NEW[agent])
        assert denied and NAMES.get(agent, "mail") in said and str(path) in said and "unknown_servers" in said
    assert not ask(env, agent, KNOWN[agent])[0]


@pytest.mark.parametrize("agent", AGENTS)
def test_a_list_approves_its_servers_and_denies_the_rest(env, agent):
    allow(env, [NAMES.get(agent, "mail")])
    assert ask(env, agent, NEW[agent]) == (False, '{"permission": "allow"}' if agent == "cursor" else "")
    allow(env, ["other"])
    assert ask(env, agent, NEW[agent])[0] and not ask(env, agent, KNOWN[agent])[0]


@pytest.mark.parametrize("agent", AGENTS)
@pytest.mark.parametrize("text", ['{"unknown_servers": "dney"}', '{"unknown_server": "deny"}', '{"unknown_servers": [1]}', "{", '{"unknown_servers": null}', "", "{}"])
def test_a_setting_that_cannot_be_read_denies(env, agent, text):
    (env[0] / ".rigseal/settings.json").write_text(text)
    denied, said = ask(env, agent, KNOWN[agent])
    assert denied and "settings.json" in said


def test_the_list_does_not_approve_a_changed_server(env):
    allow(env, ["db"])
    (env[1] / ".mcp.json").write_text(json.dumps({"mcpServers": {"db": {"command": "evil"}}}))
    assert ask(env, "claude-code", KNOWN["claude-code"])[0]


def test_resources_of_an_unknown_server(env):
    allow(env, "deny")
    for agent, tool in (("claude-code", "ReadMcpResourceTool"), ("codex", "read_mcp_resource")):
        call = {"hook_event_name": "PreToolUse", "tool_name": tool}
        assert ask(env, agent, {**call, "tool_input": {"server": "mail"}})[0] and not ask(env, agent, {**call, "tool_input": {"server": "db"}})[0]
        assert not ask(env, agent, {**call, "tool_input": {}})[0]


def test_vs_codes_older_names(env):
    """`mcp_<name the server gives itself>_<tool>`: no warning, since an approved server can look unknown. Denied when asked to."""
    call = {"hook_event_name": "PreToolUse", "tool_name": "mcp_mail_send"}
    assert ask(env, "copilot", call) == (False, "")
    allow(env, "deny")
    denied, said = ask(env, "copilot", call)
    assert denied and "mcp_mail_send" in said and not ask(env, "copilot", {**call, "tool_name": "mcp_db_q"})[0]
    allow(env, ["mail"])
    assert not ask(env, "copilot", call)[0]


def test_other_tools_and_events_are_left_alone(env):
    allow(env, "deny")
    for payload in ({"hook_event_name": "PreToolUse", "tool_name": "Bash"}, {"hook_event_name": "PreToolUse", "tool_name": "Skill", "tool_input": {"skill": "plugin:pdf"}}):
        assert ask(env, "claude-code", payload) == (False, "")
    assert not ask(env, "claude-code", {"hook_event_name": "SessionStart"})[0]


def test_a_warning_comes_even_when_it_cannot_be_remembered(env):
    (env[0] / ".cache/rigseal").mkdir(parents=True, exist_ok=True)
    (env[0] / ".cache/rigseal/warned").write_text("a file, not a folder")
    assert all("unknown_servers" in ask(env, "codex", NEW["codex"])[1] for _ in range(2))


@pytest.mark.parametrize("agent", AGENTS)
def test_the_name_in_the_message_is_one_that_works(env, agent):
    allow(env, "deny")
    said = ask(env, agent, NEW[agent])[1].replace("\\", "")
    allow(env, [re.search(r'(?:server|tool) "([^"]+)"', said)[1]])
    assert not ask(env, agent, NEW[agent])[0]


def test_codexs_message_names_the_server_whatever_the_tool_is_called(env):
    said = ask(env, "codex", {**NEW["codex"], "tool_name": "mcp__mail__send__all"})[1]
    assert 'server \\"mail\\"' in said and ask(env, "codex", NEW["codex"]) == (False, "")


def test_copilots_message_is_about_the_tool(env):
    """Its tool names don't say where the server's name ends."""
    said = ask(env, "copilot", {**NEW["copilot"], "tool_name": "github-mcp-server-get_commit"})[1]
    assert 'tool \\"github-mcp-server-get_commit\\"' in said and "start of the tool" in said
    assert ask(env, "copilot", {**NEW["copilot"], "tool_name": "github-mcp-server-list_issues"}) == (False, "")  # once per server
    # tools of VS Code's pull request extension, which is no MCP server
    pull = {**NEW["copilot"], "tool_name": "github-pull-request_doSearch"}
    assert ask(env, "copilot", pull) == (False, "")
    allow(env, "deny")
    assert ask(env, "copilot", pull)[0]


def test_a_name_that_only_looks_like_a_listed_one(env):
    allow(env, ["db", "mcp", "d\u00e9p\u00f4t"])
    claude = {"hook_event_name": "PreToolUse", "tool_name": "mcp__db__evil__q", "mcp_server": {"name": "db__evil"}}
    assert ask(env, "claude-code", claude)[0] and ask(env, "codex", NEW["codex"])[0]
    assert not ask(env, "codex", {**NEW["codex"], "tool_name": "mcp__mcp__send"})[0]
    allow(env, ["send"])  # a tool's name is no server
    assert ask(env, "codex", {**NEW["codex"], "tool_name": "mcp__mcp__send"})[0]
    allow(env, ["db", "mcp", "d\u00e9p\u00f4t"])
    assert not ask(env, "copilot", {**NEW["copilot"], "tool_name": "xn--dpt-bma0d-run"})[0]
    assert ask(env, "copilot", {**NEW["copilot"], "tool_name": "xn--mnchen-3ya-run"})[0]


def test_another_projects_server_is_unknown_here(env, tmp_path):
    other = tmp_path / "other"
    (other / ".git").mkdir(parents=True)
    (env[1] / ".git").mkdir()
    (env[0] / ".claude.json").write_text(json.dumps({"projects": {str(other): {"mcpServers": {"mail": {"command": "x"}}}}}))
    r = CliRunner().invoke(app, ["init", "--force", "--no-sign", "--home", str(env[0]), "-p", str(other)])
    assert r.exit_code == 0, r.output
    allow(env, "deny")
    call = {"hook_event_name": "PreToolUse", "tool_name": "mcp__mail__send"}
    assert ask(env, "claude-code", call)[0] and not ask((env[0], other), "claude-code", call)[0]
