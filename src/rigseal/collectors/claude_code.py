"""Collect everything Claude Code loads: settings, MCP servers, skills, commands, agents, plugins, instructions."""

from __future__ import annotations

import os
from functools import partial
from pathlib import Path

from rigseal.collectors import common
from rigseal.collectors.gitignore import ignored_in, tracked
from rigseal.model import Item, hashing, tree_digest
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
    "subagentStatusLine",
    "fileSuggestion",
    "awsAuthRefresh",
    "awsCredentialExport",
    "gcpAuthRefresh",
    "otelHeadersHelper",
)

# How Claude Code looks and thinks, changed all day from its menus. `outputStyle` and `language` are not here: they reach the prompt.
COSMETIC_KEYS = ("$schema", "theme", "model", "effortLevel", "alwaysThinkingEnabled", "verbose", "editorMode", "spinnerTipsEnabled", "prefersReducedMotion",
                 "modelSettings", "fastMode", "tui", "voice", "voiceEnabled")  # fmt: skip

# Bookkeeping at the top of an installed plugin, one file per running session. Not part of the plugin.
IN_USE = frozenset({"/.in_use"})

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
    older = user / ".config.json"  # still the one Claude Code uses when it is there
    items += _user_mcp(older if older.is_file() else (user if os.environ.get("CLAUDE_CONFIG_DIR") else home) / ".claude.json", project)
    items += skill_dirs(user / "skills", "user", skip=("synced",))
    items += _skill_plugins(user / "skills", "plugin")
    items += _synced_skills(user / "skills" / "synced")
    items += files_matching(user / "commands", ".md", "command", "user")
    items += files_matching(user / "agents", ".md", "agent", "user")
    items += files_matching(user / "rules", ".md", "rule", "user")
    items += files_matching(user / "workflows", ".js", "workflow", "user")
    items += optional_file(user / "loop.md", "user", "instructions")
    items += _plugins(user / "plugins")
    items += _synced_plugins(user / "plugins" / "synced")

    if project is not None:
        pc = project / ".claude"
        items += _settings(pc / "settings.json", "project")
        items += _local_settings(project)
        mcp_json = project / ".mcp.json"
        items += mcp_items((read_json(mcp_json) or {}).get("mcpServers"), "project", mcp_json)
        items += skill_dirs(pc / "skills", "project", within=project)
        items += _skill_plugins(pc / "skills", "project", within=project)
        items += _package_skills(project)
        items += files_matching(pc / "commands", ".md", "command", "project", within=project)
        items += files_matching(pc / "agents", ".md", "agent", "project", within=project)
        items += files_matching(pc / "rules", ".md", "rule", "project", within=project)
        items += files_matching(pc / "workflows", ".js", "workflow", "project", within=project)
        for name, scope in (("CLAUDE.md", "project"), ("CLAUDE.local.md", "local"), ("AGENTS.md", "project")):
            items += optional_file(project / name, scope, "instructions", within=project)
        for name in ("CLAUDE.md", "AGENTS.md", "loop.md"):
            items += optional_file(pc / name, "project", "instructions", within=project, name=f".claude/{name}")
    return items


def _settings(path: Path, scope: str) -> list[Item]:
    data = read_json(path)
    if data is None:
        return []
    return [common.settings_item(AGENT, path, data, scope, RISKY_SETTINGS_KEYS, COSMETIC_KEYS)]


def _local_settings(project: Path) -> list[Item]:
    """The main checkout's local settings hold in its worktrees and subfolders too, next to the folder's own."""
    main, own = (_settings(folder / ".claude" / "settings.local.json", "local") for folder in (_project_keys(project)[-1], project))
    return main if [i.sha256 for i in main] == [i.sha256 for i in own] else main + own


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


# What a marketplace entry says about a plugin without changing what it does.
ENTRY_INFO = ("name", "source", "description", "version", "author", "category", "tags", "keywords", "homepage", "repository", "license", "strict", "relativeSource", "sourceIsExternal", "displayName")

# In a plugin's own repo, but no part of the plugin: what rigseal writes after hashing it, and Claude Code's worktrees.
OWN_FILES = frozenset({"/rigseal.lock", "/rigseal.lock.sig", "/.claude/worktrees"})


def _plugins(root: Path) -> list[Item]:
    path = root / "installed_plugins.json"
    data = read_json(path)
    if data is None:
        return []
    items = []
    plugins = data.get("plugins")
    for name, installs in sorted(plugins.items()) if isinstance(plugins, dict) else []:
        for inst in installs if isinstance(installs, list) else [installs]:  # the first file format had one record, not a list
            if not isinstance(inst, dict):
                continue
            live = _source(root, name)
            where, entry = live or (inst.get("installPath"), (path, inst.get("entryDeclarations")))
            details = {"version": inst.get("version"), "plugin_scope": inst.get("scope")}
            if inst.get("gitCommitSha"):
                details["git_commit"] = inst["gitCommitSha"]
            # No path, or a relative one, would hash whatever folder rigseal was started in.
            if isinstance(where, str) and Path(where).is_absolute() and Path(where).is_dir():
                tree = partial(common.tree_item, AGENT, Path(where), "plugin", "plugin", name, details)
                if live and hashing():  # a folder somebody works in. If git ignores all of it, that is the built plugin.
                    item = tree(OWN_FILES | ignored_in(Path(where)))
                    items.append(item if item.files else tree(OWN_FILES))
                else:
                    items.append(tree(IN_USE))
                declared = {k: v for k, v in entry[1].items() if k not in ENTRY_INFO} if isinstance(entry[1], dict) else {}
                if declared:  # servers, hooks and more can sit in the marketplace's entry, outside the plugin's folder
                    item = common.settings_item(AGENT, entry[0], declared, "plugin", RISKY_SETTINGS_KEYS)
                    item.name = name
                    items.append(item)
                items += common.plugin_mcp(AGENT, Path(where), _plugin_name(Path(where), name.split("@")[0]), entry=(entry[0], declared))
            else:
                details["missing"] = True
                items.append(Item(AGENT, "plugin", "plugin", name, where if isinstance(where, str) else "", tree_digest([]), [], details))
    return items


def _plugin_name(folder: Path, default: str) -> str:
    """Claude Code names a plugin's servers after the plugin's own manifest, not after its marketplace entry."""
    name = (read_json(folder / common.MANIFEST) or {}).get("name")
    return name if isinstance(name, str) and name else default


def _source(root: Path, name: str) -> tuple[str, tuple[Path, object]] | None:
    """A plugin from a marketplace on this machine runs from the folder its marketplace lists now, not from the
    installed copy, and its entry is read there too. None for every other plugin."""
    plugin, _, market = name.rpartition("@")
    known = (read_json(root / "known_marketplaces.json") or {}).get(market)
    source = known.get("source") if isinstance(known, dict) else None
    base = known.get("installLocation") if isinstance(known, dict) else None
    if not isinstance(source, dict) or source.get("source") not in ("directory", "file") or not isinstance(base, str) or not Path(base).is_absolute():
        return None
    listing = Path(base) / ".claude-plugin" / "marketplace.json"
    doc = read_json(listing) or {}
    entries = doc.get("plugins")
    entry = next((e for e in (entries if isinstance(entries, list) else []) if isinstance(e, dict) and e.get("name") == plugin), {})
    at = entry.get("source")
    if isinstance(at, str) and not at.startswith(".") and isinstance(meta := doc.get("metadata"), dict):
        at = f"{meta.get('pluginRoot') or '.'}/{at}"
    if not isinstance(at, str) or Path(at).is_absolute() or ".." in Path(at).parts or not (Path(base) / at).is_dir():
        return None
    return str((Path(base) / at).resolve()), (listing, entry)


def _package_skills(project: Path) -> list[Item]:
    """Skills in the packages of a monorepo: a session started at the top loads them once Claude works on files there."""
    if not hashing():
        return []
    # git lists a link, not what is behind it: the folder itself or one above it can be the link.
    found = tracked(project, ":(glob)*/**/.claude/skills/**", ":(glob)*/**/.claude/skills", ":(glob)*/**/.claude")
    packages = {p[: p.index("/.claude")] for p in found if not p.startswith(".claude/")}
    items = []
    for package in sorted(packages):
        for item in skill_dirs(project / package / ".claude" / "skills", "project", within=project):
            item.name = f"{package}/{item.name}"
            items.append(item)
    return items


def _skill_plugins(root: Path, scope: str, within: Path | None = None) -> list[Item]:
    """A skill folder with a plugin manifest, as `claude plugin init` makes, is loaded as a plugin, servers included."""
    items = []
    for d in common.children(root) if root.is_dir() and not common.escapes(root, within) else []:
        manifest = d / common.MANIFEST
        if manifest.is_file() and not common.escapes(manifest, within):
            items += common.plugin_mcp(AGENT, d, _plugin_name(d, d.name), scope=scope, within=within)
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
            items.append(common.tree_item(AGENT, d, "plugin", "plugin", name, {"source": "synced"}, IN_USE))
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
