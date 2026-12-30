"""Collect what VS Code (Copilot Chat) and the Copilot CLI load: MCP servers, hooks, skills, agents, prompts, instructions.

Paths: https://docs.github.com/en/copilot/reference/hooks-reference and .../copilot-cli-reference/cli-config-dir-reference"""

from __future__ import annotations

import json
import os
import sys
from pathlib import Path

from rigseal.collectors import common
from rigseal.model import Item
from rigseal.readers import read_json

VSCODE = "vscode"
COPILOT = "copilot-cli"
RISKY_SETTINGS_KEYS = ("hooks", "disableAllHooks", "enabledPlugins", "extraKnownMarketplaces")
COSMETIC_KEYS = ("$schema", "theme", "model", "banner", "effortLevel", "contextTier", "showReasoning", "autoTier", "editorMode", "beep", "transcriptView", "colorMode", "renderMarkdown")

PLUGIN_MANIFESTS = ("plugin.json", ".plugin/plugin.json", ".github/plugin/plugin.json", common.MANIFEST)
PLUGIN_SERVERS = ("mcp.json", ".mcp.json", ".github/mcp.json")


def copilot_dir(home: Path) -> Path:
    return Path(os.environ["COPILOT_HOME"]) if os.environ.get("COPILOT_HOME") else home / ".copilot"


def vscode_user_dir(home: Path) -> Path:
    if sys.platform == "darwin":
        return home / "Library" / "Application Support" / "Code" / "User"
    if sys.platform == "win32":
        return home / "AppData" / "Roaming" / "Code" / "User"
    xdg = os.environ.get("XDG_CONFIG_HOME", "")
    return (Path(xdg) if os.path.isabs(xdg) else home / ".config") / "Code" / "User"


def collect(home: Path, project: Path | None) -> list[Item]:
    items: list[Item] = []

    user = vscode_user_dir(home)
    items += _mcp(VSCODE, user / "mcp.json", "servers", "user")
    profiles = user / "profiles"
    for profile in (d for d in common.children(profiles) if d.is_dir()) if profiles.is_dir() else []:
        items += _mcp(VSCODE, profile / "mcp.json", "servers", "user")
    items += common.files_matching(VSCODE, user / "prompts", ".md", "prompt", "user")

    copilot = copilot_dir(home)
    items += _settings(copilot / "settings.json", "user")
    items += _hook_files(copilot / "hooks", "user")
    items += _mcp(COPILOT, copilot / "mcp-config.json", "mcpServers", "user")
    items += common.skill_dirs(COPILOT, copilot / "skills", "user")
    items += common.files_matching(COPILOT, copilot / "agents", ".md", "agent", "user")
    items += common.files_matching(COPILOT, copilot / "instructions", ".md", "instructions", "user")
    items += common.optional_file(COPILOT, copilot / "copilot-instructions.md", "user", "instructions")
    markets = copilot / "installed-plugins"
    for market in (d for d in (common.children(markets) if markets.is_dir() else []) if d.is_dir()):
        items += _plugins(market)
        for plugin in (d for d in common.children(market) if d.is_dir()):
            items += common.plugin_mcp(COPILOT, plugin, plugin.name, PLUGIN_MANIFESTS, PLUGIN_SERVERS)

    if project is not None:
        items += _mcp(VSCODE, project / ".vscode" / "mcp.json", "servers", "project")
        gh = project / ".github"
        items += common.mcp_items(COPILOT, common.servers_in(gh / "mcp.json"), "project", gh / "mcp.json")
        items += _mcp(COPILOT, project / ".copilot" / "mcp-config.json", "mcpServers", "project")
        items += _settings(gh / "copilot" / "settings.json", "project")
        items += _settings(gh / "copilot" / "settings.local.json", "local")
        items += _hook_files(gh / "hooks", "project", within=project)
        items += common.files_matching(COPILOT, gh / "agents", ".md", "agent", "project", within=project)
        items += common.skill_dirs(COPILOT, project / ".copilot" / "skills", "project", within=project)
        items += common.optional_file(VSCODE, gh / "copilot-instructions.md", "project", "instructions", within=project)
        items += common.files_matching(VSCODE, gh / "instructions", ".md", "instructions", "project", within=project)
        items += common.files_matching(VSCODE, gh / "prompts", ".md", "prompt", "project", within=project)
        items += common.skill_dirs(VSCODE, gh / "skills", "project", within=project)
    return items


def _plugins(market: Path) -> list[Item]:
    """installed-plugins/<marketplace>/<plugin>/, or _direct/<source>/. A folder with files of its own is a plugin itself."""
    if any((market / m).is_file() for m in PLUGIN_MANIFESTS + PLUGIN_SERVERS) or any(p.is_file() and not p.name.startswith(".") for p in common.children(market)):
        return [common.skill_item(COPILOT, market, "plugin", "plugin")]
    items = common.skill_dirs(COPILOT, market, "plugin", kind="plugin")
    for item in items:
        item.name = f"{item.name}@{market.name}"
    return items


def _settings(path: Path, scope: str) -> list[Item]:
    data = read_json(path)
    return [] if data is None else [common.settings_item(COPILOT, path, data, scope, RISKY_SETTINGS_KEYS, COSMETIC_KEYS)]


def _hook_files(folder: Path, scope: str, within: Path | None = None) -> list[Item]:
    """Every hooks/*.json counts. VS Code's agent mode reads the same folders."""
    if (folder.is_dir() or folder.is_symlink()) and common.escapes(folder, within):
        return [common.link_item(COPILOT, folder, scope, "settings", "hooks")]
    items = []
    for path in (p for p in common.children(folder) if p.suffix == ".json") if folder.is_dir() else []:
        if common.escapes(path, within):
            items.append(common.link_item(COPILOT, path, scope, "settings", f"hooks/{path.name}"))
        elif (data := read_json(path)) is not None:
            item = common.settings_item(COPILOT, path, data, scope, RISKY_SETTINGS_KEYS)
            item.name = f"hooks/{path.name}"
            items.append(item)
    return items


def _mcp(agent: str, path: Path, key: str, scope: str) -> list[Item]:
    doc = read_json(path) or {}
    servers, inputs = doc.get(key), doc.get("inputs")
    if agent == VSCODE and isinstance(servers, dict) and isinstance(inputs, list):
        # An input of this type runs a command of VS Code when a server that names it starts, so it is part of that server.
        # One input can name another, so a server that names any counts with all of them.
        commands = [i for i in inputs if isinstance(i, dict) and i.get("type") == "command"]
        for name, cfg in servers.items():
            if commands and isinstance(cfg, dict) and "${input:" in json.dumps(cfg):
                servers = {**servers, name: {**cfg, "inputs": commands}}
    return common.mcp_items(agent, servers, scope, path)
