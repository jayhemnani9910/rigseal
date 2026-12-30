"""Collect everything Claude Code loads: settings, MCP servers, skills, commands, agents, plugins, instructions."""

from __future__ import annotations

import os
from functools import partial
from pathlib import Path

from rigseal.collectors import common
from rigseal.model import Item, tree_digest
from rigseal.readers import read_json

AGENT = "claude-code"

# Settings keys that can run code, widen permissions or redirect traffic.
RISKY_SETTINGS_KEYS = (
    "hooks",
    "disableAllHooks",
    "env",
    "apiKeyHelper",
    "permissions",
    "enableAllProjectMcpServers",
    "enabledMcpjsonServers",
    "extraKnownMarketplaces",
    "enabledPlugins",
    "statusLine",
)

# How Claude Code looks and thinks, changed all day from its menus. `outputStyle` and `language` are not here: they reach the prompt.
COSMETIC_KEYS = ("$schema", "theme", "model", "effortLevel", "alwaysThinkingEnabled", "verbose", "editorMode", "spinnerTipsEnabled", "prefersReducedMotion")

# Session bookkeeping inside synced plugins (one file per running session). Not part of the plugin.
SYNCED_PLUGIN_IGNORE = frozenset({".in_use"})

optional_file = partial(common.optional_file, AGENT)
files_matching = partial(common.files_matching, AGENT)
skill_dirs = partial(common.skill_dirs, AGENT)
mcp_items = partial(common.mcp_items, AGENT)


def claude_dir(home: Path) -> Path:
    """CLAUDE_CONFIG_DIR is how people keep a second account."""
    return Path(os.environ["CLAUDE_CONFIG_DIR"]) if os.environ.get("CLAUDE_CONFIG_DIR") else home / ".claude"


def collect(home: Path, project: Path | None) -> list[Item]:
    items: list[Item] = []
    user = claude_dir(home)

    items += _settings(user / "settings.json", "user")
    items += optional_file(user / "CLAUDE.md", "user", "instructions")
    items += _user_mcp((user if os.environ.get("CLAUDE_CONFIG_DIR") else home) / ".claude.json", project)
    items += skill_dirs(user / "skills", "user", skip=("synced",))
    items += _synced_skills(user / "skills" / "synced")
    items += files_matching(user / "commands", ".md", "command", "user")
    items += files_matching(user / "agents", ".md", "agent", "user")
    items += files_matching(user / "rules", ".md", "rule", "user")
    items += _plugins(user / "plugins" / "installed_plugins.json")
    items += _synced_plugins(user / "plugins" / "synced")

    if project is not None:
        pc = project / ".claude"
        items += _settings(pc / "settings.json", "project")
        items += _settings(pc / "settings.local.json", "local")
        mcp_json = project / ".mcp.json"
        items += mcp_items((read_json(mcp_json) or {}).get("mcpServers"), "project", mcp_json)
        items += skill_dirs(pc / "skills", "project", within=project)
        items += files_matching(pc / "commands", ".md", "command", "project", within=project)
        items += files_matching(pc / "agents", ".md", "agent", "project", within=project)
        items += files_matching(pc / "rules", ".md", "rule", "project", within=project)
        for name, scope in (("CLAUDE.md", "project"), ("CLAUDE.local.md", "local"), ("AGENTS.md", "project")):
            items += optional_file(project / name, scope, "instructions", within=project)
        items += optional_file(pc / "CLAUDE.md", "project", "instructions", within=project, name=".claude/CLAUDE.md")
    return items


def _settings(path: Path, scope: str) -> list[Item]:
    data = read_json(path)
    if data is None:
        return []
    return [common.settings_item(AGENT, path, data, scope, RISKY_SETTINGS_KEYS, COSMETIC_KEYS)]


def _user_mcp(path: Path, project: Path | None) -> list[Item]:
    data = read_json(path)
    if data is None:
        return []
    items = mcp_items(data.get("mcpServers"), "user", path)
    projects = data.get("projects")
    servers: dict = {}
    if project is not None and isinstance(projects, dict):
        for folder in _project_keys(project):
            entry = projects.get(str(folder))
            if isinstance(entry, dict) and isinstance(entry.get("mcpServers"), dict):
                servers |= entry["mcpServers"]
    return items + mcp_items(servers, "local", path)


def _project_keys(project: Path) -> list[Path]:
    """Where `claude mcp add` files a project's servers, the one Claude Code 2.1 uses last: the repo's main checkout (for a
    bare repo its git folder), from every worktree and subfolder. Older entries sit under the folder itself."""
    top = next((f for f in (project, *project.parents) if (f / ".git").exists()), project)
    main = top
    try:
        if (link := top / ".git").is_file() and link.stat().st_size < 4096 and (text := link.read_text()).startswith("gitdir:"):
            entry = (top / text.removeprefix("gitdir:").strip()).resolve()
            if (common_dir := entry / "commondir").is_file() and common_dir.stat().st_size < 4096:
                shared = (entry / common_dir.read_text().strip()).resolve()
                main = shared.parent if shared.name == ".git" else shared
    except (OSError, ValueError):
        pass
    return list(dict.fromkeys((project, top, main)))


def _plugins(path: Path) -> list[Item]:
    data = read_json(path)
    if data is None:
        return []
    items = []
    plugins = data.get("plugins")
    for name, installs in sorted(plugins.items()) if isinstance(plugins, dict) else []:
        for inst in installs if isinstance(installs, list) else [installs]:  # the first file format had one record, not a list
            if not isinstance(inst, dict):
                continue
            where = inst.get("installPath")
            details = {"version": inst.get("version"), "plugin_scope": inst.get("scope")}
            if inst.get("gitCommitSha"):
                details["git_commit"] = inst["gitCommitSha"]
            # No path, or a relative one, would hash whatever folder rigseal was started in.
            if isinstance(where, str) and Path(where).is_absolute() and Path(where).is_dir():
                items.append(common.tree_item(AGENT, Path(where), "plugin", "plugin", name, details))
                items += common.plugin_mcp(AGENT, Path(where), name.split("@")[0])
            else:
                details["missing"] = True
                items.append(Item(AGENT, "plugin", "plugin", name, where if isinstance(where, str) else "", tree_digest([]), [], details))
    return items


def _synced_plugins(root: Path) -> list[Item]:
    """Plugins synced from claude.ai: synced/<account>/<plugin>[~<marketplace>]/ with a .claude-plugin folder."""
    if not root.is_dir():
        return []
    items = []
    for account in (p for p in common.children(root) if p.is_dir()):
        for d in (p for p in common.children(account) if (p / ".claude-plugin").is_dir()):
            manifest = read_json(d / ".claude-plugin" / "plugin.json") or {}
            name = str(manifest.get("name") or d.name.split("~")[0])
            items.append(common.tree_item(AGENT, d, "plugin", "plugin", name, {"source": "synced"}, SYNCED_PLUGIN_IGNORE))
            items += common.plugin_mcp(AGENT, d, name)
    return items


def _synced_skills(root: Path) -> list[Item]:
    """Skills synced from claude.ai: synced/<account>/<skill>/SKILL.md."""
    if not root.is_dir():
        return []
    items = []
    for account in (p for p in common.children(root) if p.is_dir()):
        items += [common.skill_item(AGENT, d, "synced") for d in common.children(account) if d.is_dir()]
    return items
