"""Collect what Devin (Windsurf until June 2026) loads from its own folders, new and old names: MCP servers, hooks,
skills, rules, workflows. It also imports Claude Code's, Cursor's and others' config, which their own collectors read.

Paths: https://docs.devin.ai/cli/extensibility/mcp/configuration, /cli/extensibility/skills/overview,
/cli/extensibility/rules, /cli/extensibility/hooks/overview, /cli/reference/configuration/read-config-from"""

from __future__ import annotations

import os
import sys
from pathlib import Path

from rigseal.collectors import common
from rigseal.model import Item
from rigseal.readers import read_json

AGENT = "devin"
CHANNELS = ("windsurf", "windsurf-next", "windsurf-insiders")
RISKY_CONFIG_KEYS = ("hooks", "mcpServers", "permissions", "read_config_from")
# `agent` holds the models you pick, nothing else.
COSMETIC_KEYS = ("agent", "theme_mode", "keymap", "notify", "unicode_mode", "show_path", "show_hints", "show_timestamps", "typewriter")


def collect(home: Path, project: Path | None) -> list[Item]:
    items: list[Item] = []
    for root in _user_dirs(home):
        items += _config(root / "config.json", "user")
        items += _mcp(root / "mcp_config.json", "user")
        items += common.skill_dirs(AGENT, root / "skills", "user")
        items += common.optional_file(AGENT, root / "AGENTS.md", "user", "instructions")
    items += _rules(home / ".devin", "user")

    codeium = home / ".codeium"
    items += _mcp(codeium / "mcp_config.json", "user")
    items += _config(codeium / "hooks.json", "user")
    for root in (codeium / c for c in CHANNELS):
        items += _mcp(root / "mcp_config.json", "user")
        items += _config(root / "hooks.json", "user")
        items += common.skill_dirs(AGENT, root / "skills", "user")
        items += common.optional_file(AGENT, root / "memories" / "global_rules.md", "user", "rule")
        items += common.files_matching(AGENT, root / "global_workflows", ".md", "command", "user")

    for root in _system_dirs():
        items += _config(root / "hooks.json", "system")
        items += common.skill_dirs(AGENT, root / "skills", "system")
        items += common.files_matching(AGENT, root / "rules", ".md", "rule", "system")
        items += common.files_matching(AGENT, root / "workflows", ".md", "command", "system")

    if project is not None:
        for name, scope in (("config.json", "project"), ("config.local.json", "local"), ("hooks.v1.json", "project")):
            items += _config(project / ".devin" / name, scope)
        items += _mcp(project / ".devin" / "mcp_config.json", "project")
        items += _mcp(project / ".devin" / "mcp_config.local.json", "local")
        items += _config(project / ".windsurf" / "hooks.json", "project")
        for root in (project / ".devin", project / ".windsurf"):
            items += _rules(root, "project", within=project)
            items += common.files_matching(AGENT, root / "workflows", ".md", "command", "project", within=project)
        for root in (project / ".devin", project / ".windsurf", project / ".codeium"):
            items += common.skill_dirs(AGENT, root / "skills", "project", within=project)
        for name, scope in ((".windsurfrules", "project"), ("AGENT.md", "project"), ("AGENTS.local.md", "local")):
            items += common.optional_file(AGENT, project / name, scope, "rule", within=project)
    return items


def _user_dirs(home: Path) -> list[Path]:
    if sys.platform == "win32":
        return [home / "AppData" / "Roaming" / "devin"]
    dirs = [home / ".config" / "devin"]
    if os.environ.get("XDG_CONFIG_HOME"):
        dirs.append(Path(os.environ["XDG_CONFIG_HOME"]) / "devin")
    return list(dict.fromkeys(dirs))


def _system_dirs() -> list[Path]:
    if sys.platform == "darwin":
        base, names = Path("/Library/Application Support"), ("Devin", "Windsurf")
    elif sys.platform == "win32":
        base, names = Path(r"C:\ProgramData"), ("Devin", "Windsurf")
    else:
        base, names = Path("/etc"), ("devin", "windsurf")
    return [base / n for n in names]


def _rules(root: Path, scope: str, within: Path | None = None) -> list[Item]:
    return [
        *common.files_matching(AGENT, root / "rules", ".md", "rule", scope, within=within),
        *common.optional_file(AGENT, root / "global_rules.md", scope, "rule", within=within),
    ]


def _config(path: Path, scope: str) -> list[Item]:
    """A settings or hooks file, and the servers older versions kept in it."""
    data = read_json(path)
    if data is None:
        return []
    return [common.settings_item(AGENT, path, data, scope, RISKY_CONFIG_KEYS, COSMETIC_KEYS), *common.mcp_items(AGENT, data.get("mcpServers"), scope, path)]


def _mcp(path: Path, scope: str) -> list[Item]:
    return common.mcp_items(AGENT, (read_json(path) or {}).get("mcpServers"), scope, path)
