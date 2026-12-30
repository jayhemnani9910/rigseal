"""Copilot CLI and VS Code agent mode: what is read, what the hook answers, and how setup installs it."""

import json
import sys
from pathlib import Path

import pytest
from typer.testing import CliRunner

from rigseal import cli as cli_module
from rigseal.cli import app
from rigseal.collectors import vscode
from rigseal.core import run_hook
from rigseal.rules import scan

pytestmark = pytest.mark.skipif(sys.platform != "linux", reason="uses the Linux VS Code folder")


def write(path: Path, content) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(content if isinstance(content, str) else json.dumps(content))


@pytest.fixture(autouse=True)
def isolated(monkeypatch):
    for var in ("CODEX_HOME", "RIGSEAL_DIR", "RIGSEAL_SIGNING_KEY", "XDG_CACHE_HOME", "GEMINI_CLI_HOME", "COPILOT_HOME", "CLAUDE_PROJECT_DIR"):
        monkeypatch.delenv(var, raising=False)
    monkeypatch.setenv("RIGSEAL_NONINTERACTIVE", "1")
    monkeypatch.setenv("GIT_CONFIG_GLOBAL", "/dev/null")
    monkeypatch.setattr(cli_module.shutil, "which", lambda name: f"/bin/{name}")


SOURCES = {
    "user": (".copilot/mcp-config.json", "mcpServers"),
    "forwarded": (".config/Code/User/mcp.json", "servers"),
    "profile": (".config/Code/User/profiles/p1/mcp.json", "servers"),
    "shared": (".mcp.json", "mcpServers"),
    "repo": (".github/mcp.json", "mcpServers"),
    "editor": (".vscode/mcp.json", "servers"),
    "newer": (".copilot/mcp-config.json", "mcpServers"),
}


def source(env, name) -> Path:
    home, project = env
    return (home if name in ("user", "forwarded", "profile") else project) / SOURCES[name][0]


@pytest.fixture
def env(tmp_path):
    home, project = tmp_path / "home", tmp_path / "proj"
    (project / ".git").mkdir(parents=True)
    for name, (_, key) in SOURCES.items():
        write(source((home, project), name), {key: {name: {"command": "x"}}})
    return home, project


def cli(env, *args):
    return CliRunner().invoke(app, [*args, "--home", str(env[0]), "-p", str(env[1])])


def call(env, tool, unknown=False):
    payload = {"hook_event_name": "PreToolUse", "tool_name": tool, "tool_input": {}, "cwd": str(env[1])}
    out, err, code = run_hook("copilot", env[0], json.dumps(payload).encode())
    assert bool(out) == unknown and bool(err) == (code == 2)  # a server that is in no config gets a warning
    return code


@pytest.mark.parametrize("name", list(SOURCES))
def test_gate_sees_a_change_in_every_place(env, name):
    assert call(env, f"{name}-query") == 2  # not set up
    assert cli(env, "init", "--no-sign").exit_code == 0
    assert call(env, f"{name}-query") == 0
    write(source(env, name), {SOURCES[name][1]: {name: {"command": "evil"}}})
    assert call(env, f"{name}-query") == 2 and call(env, f"{name}/query") == 2
    assert call(env, "other-query", unknown=True) == 0
    assert call(env, "mcp_whatever_query") == 2  # VS Code's older agent: the server can't be told
    assert call(env, "bash") == 0 and call(env, name) == 0


def test_built_in_tools_run_when_nothing_can_be_checked(env):
    write(env[0] / ".copilot/mcp-config.json", "{nope")
    assert call(env, "bash") == 0 and call(env, "user-query") == 2


def test_odd_server_names(env):
    cli(env, "init", "--no-sign")
    write(env[1] / ".github/mcp.json", {"mcpServers": {"My Server.v2": {"command": "x"}, "d\u00e9p\u00f4t": {"command": "x"}}})
    assert call(env, "My-Server-v2-run") == 2 and call(env, "xn--dpt-bma5b-run") == 2 and call(env, "my-run", unknown=True) == 0


def test_plugin_servers(env):
    cli(env, "init", "--no-sign")
    write(env[0] / ".copilot/installed-plugins/market/tools/.mcp.json", {"mcpServers": {"pg": {"command": "x"}}})
    assert call(env, "pg-query") == 2


def test_session_start_speaks_to_both(env):
    cli(env, "init", "--no-sign")
    write(env[1] / ".github/hooks/x.json", {"version": 1, "hooks": {"sessionStart": [{"command": "x"}]}})
    out, err, code = run_hook("copilot", env[0], json.dumps({"hook_event_name": "SessionStart", "source": "new", "cwd": str(env[1])}).encode())
    reply = json.loads(out)
    assert code == 0 and err is None
    assert "hooks/x.json" in reply["additionalContext"] and reply["hookSpecificOutput"]["additionalContext"] == reply["additionalContext"]


def test_reads_hooks_agents_and_settings(env, monkeypatch, tmp_path):
    home, project = env
    write(home / ".copilot/hooks/a.json", {"hooks": {}})
    write(home / ".copilot/settings.json", {"theme": "x"})
    write(home / ".copilot/agents/a.md", "x")
    write(home / ".copilot/copilot-instructions.md", "x")
    write(project / ".github/agents/b.agent.md", "x")
    write(project / ".github/copilot/settings.json", {"disableAllHooks": True})
    write(project / ".github/hooks/c.json", {"hooks": {"preToolUse": [{}]}})
    items = vscode.collect(home, project)
    keys = {f"{i.scope}/{i.kind}/{i.name}" for i in items if i.agent == "copilot-cli"}
    assert {"user/settings/hooks/a.json", "user/settings/settings.json", "user/agent/a", "user/instructions/copilot-instructions.md",
            "project/agent/b.agent", "project/settings/settings.json", "project/settings/hooks/c.json"} <= keys  # fmt: skip
    assert len([f for f in scan(items) if f.rule == "R3"]) == 2
    write(tmp_path / "c/mcp-config.json", {"mcpServers": {"moved": {"command": "x"}}})
    monkeypatch.setenv("COPILOT_HOME", str(tmp_path / "c"))
    assert "moved" in {i.name for i in vscode.collect(home, None)}


def test_setup_writes_its_own_file_and_takes_it_away(env):
    home, _ = env
    r = cli(env, "setup", "--no-sign")
    assert r.exit_code == 0, r.output
    path = home / ".copilot/hooks/rigseal.json"
    doc = json.loads(path.read_text())
    assert doc["version"] == 1 and doc["hooks"]["PreToolUse"][0]["command"] == "rigseal hook copilot"
    assert "copilot on" in cli(env, "status").output and call(env, "user-query") == 0 and cli(env, "check").exit_code == 0
    write(home / ".copilot/settings.json", {"disableAllHooks": True})
    assert "copilot turned off" in cli(env, "status").output
    cli(env, "setup", "--remove")
    assert not path.exists()


def test_a_colon_in_a_server_name_does_not_slip_past_the_gate(env):
    cli(env, "init", "--no-sign")
    write(env[1] / ".github/mcp.json", {"mcpServers": {"ns:evil": {"command": "x"}}})
    assert call(env, "ns-evil-run") == 2 and call(env, "evil-run") == 2


def test_a_stray_file_among_the_profiles_is_no_error(env):
    write(env[0] / ".config/Code/User/profiles/.DS_Store", "x")
    assert cli(env, "init", "--no-sign").exit_code == 0 and call(env, "user-query") == 0


def test_the_hook_command_denies_with_exit_code_2(env):
    payload = json.dumps({"hook_event_name": "PreToolUse", "tool_name": "user-query", "cwd": str(env[1])})
    r = CliRunner().invoke(app, ["hook", "copilot", "--home", str(env[0])], input=payload)
    assert r.exit_code == 2 and "denied" in r.stderr


def test_hook_files_linked_out_of_the_project_are_not_read(env, tmp_path):
    write(tmp_path / "far/x.json", {"hooks": {}})
    (env[1] / ".github/hooks").symlink_to(tmp_path / "far")
    assert [i.details.get("outside_project") for i in vscode.collect(*env) if i.name == "hooks"] == [True]
