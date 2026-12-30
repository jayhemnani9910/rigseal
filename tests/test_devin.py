"""Devin, called Windsurf until June 2026: both sets of folders are read."""

import json
from pathlib import Path

import pytest

from rigseal.collectors import devin
from rigseal.rules import scan


def write(path: Path, content) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(content if isinstance(content, str) else json.dumps(content))


@pytest.fixture(autouse=True)
def isolated(monkeypatch, tmp_path):
    monkeypatch.delenv("XDG_CONFIG_HOME", raising=False)
    monkeypatch.setattr(devin, "_system_dirs", lambda: [tmp_path / "etc/devin"])


def keys(home, project=None):
    return {f"{i.scope}/{i.kind}/{i.name}" for i in devin.collect(home, project)}


def test_reads_the_new_folders(tmp_path):
    home, project = tmp_path / "h", tmp_path / "p"
    write(home / ".config/devin/mcp_config.json", '{"mcpServers": {"gh": {"command": "npx"}}} // mine')
    write(home / ".config/devin/skills/s/SKILL.md", "x")
    write(home / ".config/devin/AGENTS.md", "x")
    write(home / ".devin/rules/r.md", "x")
    write(tmp_path / "etc/devin/hooks.json", {"hooks": {}})
    write(project / ".devin/mcp_config.json", {"mcpServers": {"db": {"command": "x"}}})
    write(project / ".devin/mcp_config.local.json", {"mcpServers": {"mine": {"command": "x"}}})
    write(project / ".devin/config.json", {"mcpServers": {"old": {"command": "x"}}})
    write(project / ".devin/hooks.v1.json", {"PreToolUse": []})
    write(project / ".devin/workflows/w.md", "x")
    assert keys(home, project) == {
        "user/mcp/gh", "user/skill/s", "user/instructions/AGENTS.md", "user/rule/r", "system/settings/hooks.json",
        "project/mcp/db", "local/mcp/mine", "project/settings/config.json", "project/mcp/old", "project/settings/hooks.v1.json",
        "project/command/w",
    }  # fmt: skip


def test_reads_the_windsurf_folders(tmp_path):
    home, project = tmp_path / "h", tmp_path / "p"
    write(home / ".codeium/windsurf/mcp_config.json", {"mcpServers": {"r": {"serverUrl": "https://u:pw@x.example/mcp", "headers": {"K": "secret"}}}})
    write(home / ".codeium/windsurf/memories/global_rules.md", "x")
    write(home / ".codeium/windsurf-next/skills/s/SKILL.md", "x")
    write(project / ".windsurf/rules/r.md", "x")
    write(project / ".windsurf/hooks.json", {"hooks": {"pre_mcp_tool_use": [{"command": "x"}]}})
    write(project / ".windsurfrules", "x")
    assert keys(home, project) == {
        "user/mcp/r", "user/rule/global_rules.md", "user/skill/s", "project/rule/r", "project/settings/hooks.json", "project/rule/.windsurfrules",
    }  # fmt: skip
    server = next(i for i in devin.collect(home, None) if i.kind == "mcp")
    assert server.details == {"transport": "http", "host": "x.example", "headers_keys": ["K"]}


def test_xdg_config_home_is_read_too(tmp_path, monkeypatch):
    write(tmp_path / "xdg/devin/mcp_config.json", {"mcpServers": {"a": {"command": "x"}}})
    monkeypatch.setenv("XDG_CONFIG_HOME", str(tmp_path / "xdg"))
    assert keys(tmp_path / "h") == {"user/mcp/a"}


@pytest.mark.parametrize(("name", "doc", "hits"), [
    ("hooks.v1.json", {"PreToolUse": [{"hooks": []}]}, 1), ("config.json", {"hooks": {"Stop": []}}, 1),
    ("config.json", {"theme": "x"}, 0), ("hooks.v1.json", {}, 0),
])  # fmt: skip
def test_r3_flags_hooks_a_repo_brings(tmp_path, name, doc, hits):
    write(tmp_path / "p/.devin" / name, doc)
    assert len([f for f in scan(devin.collect(tmp_path / "h", tmp_path / "p")) if f.rule == "R3"]) == hits
