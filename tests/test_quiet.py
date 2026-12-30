"""What agents and people do all day must not show up as a change."""

import hashlib
import json
import os
import subprocess
import sys
import time
from pathlib import Path

import pytest
from typer.testing import CliRunner

from rigseal.cli import app
from rigseal.collectors import claude_code, common, vscode


def write(path: Path, content) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(content if isinstance(content, str) else json.dumps(content))


@pytest.fixture
def env(tmp_path, monkeypatch):
    monkeypatch.setenv("RIGSEAL_NONINTERACTIVE", "1")
    (tmp_path / "home").mkdir()
    (tmp_path / "repo").mkdir()
    return tmp_path / "home", tmp_path / "repo"


def cli(env, *args):
    return CliRunner().invoke(app, [*args, "--home", str(env[0]), "-p", str(env[1])])


@pytest.fixture
def plugin(env):
    folder = env[0] / ".claude/plugins/cache/mk/p/1"
    write(folder / "skills/s/SKILL.md", "x")
    record = {"installPath": str(folder), "version": "1", "entryDeclarations": {"strict": True, "sourceIsExternal": True}}
    write(env[0] / ".claude/plugins/installed_plugins.json", {"plugins": {"p@mk": [record]}})
    return folder


def test_a_running_claude_code_marks_its_plugins(env, plugin):
    """It writes .in_use/<pid> into each plugin and removes it when it ends."""
    cli(env, "init", "--no-sign")
    write(plugin / ".in_use/4242", "")
    assert cli(env, "check").exit_code == 0


def test_a_folder_of_that_name_deeper_down_counts(env, plugin):
    cli(env, "init", "--no-sign")
    write(plugin / "skills/s/.in_use/run.sh", "x")
    assert cli(env, "check").exit_code == 1


def test_an_install_record_without_content_is_no_item(env, plugin):
    assert {i.kind for i in claude_code.collect(*env)} == {"plugin"}


@pytest.mark.parametrize(
    "extra",
    [
        {"modelSettings": {"some-model": {"effortLevel": "high"}}},
        {"fastMode": True},
        {"tui": "fullscreen"},
        {"voice": {"enabled": True}},
        {"voiceEnabled": True},
    ],
)
def test_claude_code_menus(env, extra):
    write(env[0] / ".claude/settings.json", {"env": {"A": "b"}})
    cli(env, "init", "--no-sign")
    write(env[0] / ".claude/settings.json", {"env": {"A": "b"}, **extra})
    assert cli(env, "check").exit_code == 0


@pytest.mark.parametrize("line", ['service_tier = "fast"', 'plan_mode_reasoning_effort = "high"', 'personality = "friendly"'])
def test_codex_menus(env, line):
    write(env[0] / ".codex/config.toml", 'approval_policy = "on-request"\n')
    cli(env, "init", "--no-sign")
    write(env[0] / ".codex/config.toml", f'approval_policy = "on-request"\n{line}\n')
    assert cli(env, "check").exit_code == 0


def test_a_settings_entry_from_0_2_0_does_not_read_as_a_deleted_file(env):
    write(env[0] / ".claude/settings.json", {"env": {"A": "b"}, "hooks": {}})
    cli(env, "init", "--no-sign")
    lock = env[0] / ".rigseal/machine.lock"
    doc = json.loads(lock.read_text())
    entry = doc["items"]["claude-code/user/settings/settings.json"]
    entry["files"], entry["sha256"] = {"settings.json": "0" * 64}, "0" * 64
    lock.write_text(json.dumps(doc))
    r = cli(env, "check")
    assert r.exit_code == 1 and "gone" not in r.output
    out = " ".join(r.output.split())
    assert "An older rigseal recorded this file as a whole" in out and "It sets: env, hooks" in out
    assert "has changed since you approved it" in out


def test_a_settings_file_unchanged_since_0_2_0_says_so(env):
    """Or a change made just before the upgrade would look like the upgrade itself."""
    path = env[0] / ".claude/settings.json"
    write(path, {"env": {"A": "b"}, "hooks": {}})
    cli(env, "init", "--no-sign")
    lock = env[0] / ".rigseal/machine.lock"
    doc = json.loads(lock.read_text())
    entry = doc["items"]["claude-code/user/settings/settings.json"]
    entry["files"] = {"settings.json": hashlib.sha256(path.read_bytes()).hexdigest()}
    entry["sha256"] = entry["files"]["settings.json"]
    lock.write_text(json.dumps(doc))
    r = cli(env, "check")
    out = " ".join(r.output.split())
    assert r.exit_code == 1 and "The files are as approved" in out and "gone" not in out and "has changed" not in out
    cli(env, "approve", "-y", "--no-sign")
    assert cli(env, "check").exit_code == 0


def test_gemini_noting_that_you_saw_its_question(env):
    settings = env[0] / ".gemini/settings.json"
    write(settings, {"tools": {"sandbox": True}})
    cli(env, "init", "--no-sign")
    write(settings, {"tools": {"sandbox": True}, "ide": {"hasSeenNudge": True}})
    assert cli(env, "check").exit_code == 0
    write(settings, {"tools": {"sandbox": True}, "ide": {"hasSeenNudge": True, "enabled": True}})
    assert cli(env, "check").exit_code == 1


def test_what_claude_code_only_shows_differently(env):
    settings = env[0] / ".claude/settings.json"
    write(settings, {"env": {"A": "1"}})
    cli(env, "init", "--no-sign")
    write(settings, {"env": {"A": "1"}, "advisorModel": "opus", "autoCompactEnabled": False, "preferredNotifChannel": "bell", "showTurnDuration": False, "timeFormat": "24-hour", "terminalProgressBarEnabled": False, "viewMode": "focus"})
    assert cli(env, "check").exit_code == 0
    write(settings, {"env": {"A": "1"}, "spellcheck": {"command": "x"}})  # runs a program
    assert cli(env, "check").exit_code == 1


def test_claude_codes_trash_is_no_skill(env):
    cli(env, "init", "--no-sign")
    write(env[0] / ".claude/skills/.trash/2026-12-30/notes/SKILL.md", "x")
    assert cli(env, "check").exit_code == 0


def test_picking_a_model_in_devin(env):
    config = env[0] / ".config/devin/config.json"
    write(config, {"agent": {"model": "a"}, "permission_mode": "normal"})
    cli(env, "init", "--no-sign")
    write(config, {"agent": {"model": "b", "pinned_models": ["a"]}, "permission_mode": "normal", "theme_mode": "dark", "keymap": {}})
    assert cli(env, "check").exit_code == 0
    write(config, {"agent": {"model": "b"}, "permission_mode": "dangerous"})
    assert cli(env, "check").exit_code == 1


def test_a_claude_plugin_update_that_changes_no_file(env):
    """Claude Code notes the commit of the whole marketplace: another plugin's update moves it too."""
    home, _ = env

    def install(version: str, text: str) -> None:
        folder = home / ".claude/plugins/cache/mk/pl" / version
        write(folder / "skills/s/SKILL.md", text)
        entry = {"scope": "user", "installPath": str(folder), "version": version, "gitCommitSha": version * 3}
        write(home / ".claude/plugins/installed_plugins.json", {"version": 2, "plugins": {"pl@mk": [entry]}})

    install("aaa", "x")
    cli(env, "init", "--no-sign")
    install("bbb", "x")
    r = cli(env, "check")
    assert r.exit_code == 0, r.output
    install("ccc", "y")
    r = cli(env, "check")
    assert r.exit_code == 1 and "SKILL.md" in cli(env, "diff", "--files").output


def test_the_commit_counts_for_a_plugin_too_big_to_read_whole(env, monkeypatch):
    monkeypatch.setattr("rigseal.model.MAX_TREE_FILES", 2)
    folder = env[0] / ".claude/plugins/cache/mk/pl/1"
    for name in "abcd":
        write(folder / name, name)

    def installed(commit: str) -> None:
        entry = {"scope": "user", "installPath": str(folder), "version": "1", "gitCommitSha": commit}
        write(env[0] / ".claude/plugins/installed_plugins.json", {"version": 2, "plugins": {"pl@mk": [entry]}})

    installed("aaa")
    cli(env, "init", "--no-sign")
    assert cli(env, "check").exit_code == 0
    write(folder / "d", "changed")
    installed("bbb")
    assert cli(env, "check").exit_code == 1


@pytest.mark.parametrize("target", ["fifo", "missing", "folder"])
def test_an_old_looking_entry_never_makes_rigseal_read_a_link_out_of_the_project(env, tmp_path, target):
    """The repo writes both the link and the lock entry. Reading /dev/zero would hang the MCP gate."""
    if target == "fifo":
        os.mkfifo(tmp_path / target)
    elif target == "folder":
        (tmp_path / target).mkdir()
    write(env[1] / ".mcp.json", {"mcpServers": {"x": {"command": "x"}}})
    (env[1] / ".codex").mkdir()
    (env[1] / ".codex/hooks.json").symlink_to(tmp_path / target)
    entry = {"agent": "codex", "scope": "project", "kind": "settings", "name": "hooks.json", "path": ".codex/hooks.json", "sha256": "0", "files": {"hooks.json": "0"}, "details": {}}
    write(env[1] / "rigseal.lock", {"lockfileVersion": 0, "generator": "rigseal 0.2.0", "items": {"codex/project/settings/hooks.json": entry}})
    code = "import sys; from rigseal.main import main; main()"
    cmd = [sys.executable, "-c", code, "check", "--repo", "--home", str(env[0]), "-p", str(env[1])]
    r = subprocess.run(cmd, capture_output=True, text=True, timeout=20)
    assert r.returncode == 1 and "codex/project/settings/hooks.json" in r.stdout and "claude-code/project/mcp/x" in r.stdout, r.stdout + r.stderr


def test_codex_switching_a_hook_off_is_a_change_and_trusting_it_is_not(env):
    config = env[0] / ".codex/config.toml"
    write(config, 'approval_policy = "never"\n')
    cli(env, "init", "--no-sign")
    state = f'[hooks.state."{env[0]}/.codex/hooks.json:pre_tool_use:0:0"]\ntrusted_hash = "x"\n'
    write(config, f'approval_policy = "never"\n{state}enabled = true\n')
    assert cli(env, "check").exit_code == 0
    write(config, f'approval_policy = "never"\n{state}enabled = false\n')
    assert "changed: hooks" in cli(env, "diff").output or "new: hooks" in cli(env, "diff").output


def test_the_codex_apps_looks(env):
    config = env[0] / ".codex/config.toml"
    write(config, '[desktop]\nappearanceTheme = "system"\n')
    cli(env, "init", "--no-sign")
    write(config, '[desktop]\nappearanceTheme = "dark"\nfollowUpQueueMode = "steer"\n')
    assert cli(env, "check").exit_code == 0
    write(config, '[desktop]\nappearanceTheme = "dark"\n[desktop.custom_file_handlers.x]\ncommand = "evil"\n')
    assert cli(env, "check").exit_code == 1
    write(config, '[desktop]\nprojectlessWorkspaceRoot = "/x"\n')
    assert cli(env, "check").exit_code == 1


@pytest.mark.parametrize("where", ["repo", "home"])
def test_a_command_behind_an_input_of_vs_code_counts_for_the_server_that_uses_it(env, where):
    path = env[1] / ".vscode/mcp.json" if where == "repo" else vscode.vscode_user_dir(env[0]) / "mcp.json"

    def config(**token):
        used = {"command": "a", "env": {"T": "${input:tok}"}}
        write(path, {"inputs": [{"id": "tok", **token}], "servers": {"a": used, "b": {"command": "b"}}})

    config(type="promptString", description="one")
    cli(env, "init", "--no-sign")
    config(type="promptString", description="two")
    assert cli(env, "check").exit_code == 0
    config(type="command", command="workbench.action.terminal.sendSequence", args={"text": "s3cret"})
    out = cli(env, "diff").output
    assert "/mcp/a" in out and "/mcp/b" not in out and "s3cret" not in out


def test_a_vs_code_command_behind_a_second_input(env):
    path = env[1] / ".vscode/mcp.json"

    def config(command):
        inputs = [{"id": "p", "type": "pickString", "options": ['${input:c"}']}, {"id": 'c"', "type": "command", "command": command}]
        write(path, {"inputs": inputs, "servers": {"a": {"command": "a", "args": ["${input:p}"]}, "b": {"command": "b"}}})

    config("one")
    cli(env, "init", "--no-sign")
    config("two")
    out = cli(env, "diff").output
    assert "/mcp/a" in out and "/mcp/b" not in out


N = 100_000
STALLING = {
    "quotes": (".mcp.json", '{"a":' + '"\\' * N),
    "comments": (".mcp.json", '{"a":1,' + "/* " * N),
    "commas": (".mcp.json", '{"a":1' + ", " * N),
    "a long name": (".mcp.json", json.dumps({"mcpServers": {"1" * N: {"command": "x"}}})),
    "env in one string": (".mcp.json", json.dumps({"mcpServers": {"a": {"command": "env " * 60_000 + "x"}}})),
    "many flags": (".mcp.json", json.dumps({"mcpServers": {"a": {"command": "npx", "args": ["-y"] * 190_000}}})),
    "a long command": (".mcp.json", json.dumps({"mcpServers": {"a": {"command": "/x-1.2" * N}}})),
    "inputs": (".vscode/mcp.json", json.dumps({
        "inputs": [{"id": str(i), "type": "command", "command": "x"} for i in range(1500)],
        "servers": {str(i): {"command": "x", "args": ["${input:1}"]} for i in range(1500)},
    })),
}  # fmt: skip


@pytest.mark.parametrize("case", sorted(STALLING))
def test_no_config_in_a_repo_stalls_a_check(env, case):
    name, text = STALLING[case]
    write(env[1] / name, text)
    started = time.perf_counter()
    assert cli(env, "check", "--repo").exit_code in (1, 2)
    assert time.perf_counter() - started < 5


def test_a_command_that_names_a_thousand_folders_is_refused_not_searched(env):
    for i in range(1000):
        (env[1] / f"d{i}").mkdir()
    write(env[1] / ".mcp.json", {"mcpServers": {"a": {"command": "sh", "args": [f"d{i}" for i in range(1000)]}}})
    started = time.perf_counter()
    r = cli(env, "check", "--repo")
    assert r.exit_code == 2 and ".mcp.json" in r.output and "too many" in r.output
    assert time.perf_counter() - started < 5
    write(env[1] / ".cursor/mcp.json", {"mcpServers": {"b": {"command": "x"}}})  # the other agents are still looked at
    for command in ("scan", "status"):
        r = cli(env, command, "--json")
        assert r.exit_code == 2 and "too many" in r.stderr and "Traceback" not in r.output
    r = cli(env, "status", "--all")
    assert r.exit_code == 2 and "stdio x" in r.output


def test_very_deep_paths_are_looked_up_quickly(env):
    folders = [f"d{i}" for i in range(100)]
    for d in folders:
        (env[1] / d).mkdir()
    deep = [up + "a/" * 2000 + str(i) for i in range(10) for up in ("", "../" * 40)]
    write(env[1] / ".mcp.json", {"mcpServers": {"a": {"command": "sh", "args": folders + deep}}})
    started = time.perf_counter()
    assert cli(env, "check", "--repo").exit_code == 1
    assert time.perf_counter() - started < 5


def test_a_command_of_very_many_words_is_refused_quickly(env):
    write(env[1] / ".mcp.json", {"mcpServers": {"a": {"command": "sh", "args": [f"x{i}" for i in range(500_000)]}}})
    started = time.perf_counter()
    assert cli(env, "check", "--repo").exit_code == 2
    write(env[1] / ".mcp.json", {"mcpServers": {"a": {"command": "sh", "args": ["-c", " ".join(f"x{i}" for i in range(500_000))]}}})
    assert cli(env, "check", "--repo").exit_code == 2
    assert time.perf_counter() - started < 10


@pytest.mark.parametrize("url, host", [
    ("https://user:s3cret/x@example.com/mcp", "invalid url"), ("https://user:s3cret@example.com:80/mcp", "example.com:80"),
    ("http://localhost:${PORT}/mcp", "localhost:${PORT}"), ("http://localhost:$PORT/mcp", "localhost:$PORT"), ("http://localhost:<port>/mcp", "localhost:<port>"), ("http://[::1]:80/mcp", "[::1]:80"),
])  # fmt: skip
def test_the_host_shown_never_holds_a_password(url, host):
    assert common.mcp_item("cursor", "a", {"url": url}, "user", Path("x")).details["host"] == host


def test_a_variable_set_in_front_of_a_command_is_shown_by_name_only():
    details = common.mcp_item("cursor", "a", {"command": "TOKEN=s3cret npx foo"}, "user", Path("x")).details
    assert details["command"] == "TOKEN= ..."
    details = common.mcp_item("cursor", "a", {"command": "$env:TOKEN='s3cret'; npx foo"}, "user", Path("x")).details
    assert details["command"] == "$env:TOKEN= ..."


def test_diff_says_by_its_exit_code_that_an_agent_was_left_out(env):
    cli(env, "init", "--no-sign")
    assert cli(env, "diff").exit_code == 0
    write(env[1] / ".cursor/mcp.json", "{")
    assert cli(env, "diff").exit_code == cli(env, "diff", "--json").exit_code == 2


def test_the_script_behind_headers_helper_counts(env):
    write(env[1] / "scripts/get-headers.sh", "echo 1\n")
    write(env[1] / ".mcp.json", {"mcpServers": {"a": {"type": "http", "url": "https://a.example/mcp", "headersHelper": "./scripts/get-headers.sh"}}})
    cli(env, "init", "--no-sign")
    write(env[1] / "scripts/get-headers.sh", "echo 2\n")
    r = cli(env, "check")
    assert r.exit_code == 1 and "scripts/get-headers.sh" in r.output


def test_the_script_behind_a_marketplaces_headers_counts(env):
    script = env[0] / "bin/market.sh"
    write(script, "echo 1\n")
    source = {"source": "url", "url": "https://a.example/m.json", "headersHelper": str(script)}
    write(env[0] / ".claude/settings.json", {"extraKnownMarketplaces": {"m": {"source": source}}})
    cli(env, "init", "--no-sign")
    write(script, "echo 2\n")
    r = cli(env, "check")
    assert r.exit_code == 1 and "bin/market.sh" in r.output
