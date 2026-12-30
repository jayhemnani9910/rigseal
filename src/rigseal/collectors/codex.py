"""Collect what OpenAI Codex loads: config.toml (MCP servers, hooks, plugins), hooks.json, skills, plugins, rules, AGENTS.md."""

from __future__ import annotations

import os
from functools import partial
from pathlib import Path

from rigseal.collectors import common
from rigseal.model import Item
from rigseal.readers import read_json, read_toml

AGENT = "codex"

RISKY_CONFIG_KEYS = (
    "approval_policy",
    "sandbox_mode",
    "hooks",
    "notify",
    "shell_environment_policy",
    "model_providers",
    "marketplaces",
    "plugins",
)

# What Codex writes itself: looks, model choice, dismissed notices, which folders you trust (their config is read here anyway).
COSMETIC_KEYS = ("model", "model_reasoning_effort", "model_reasoning_summary", "model_verbosity", "plan_mode_reasoning_effort", "service_tier", "personality", "tui", "notice", "projects")

DESKTOP_KEYS = ("custom_file_handlers", "git-worktree-root", "defaultProjectParent", "projectlessWorkspaceRoot", "uninstall_codex_home")

optional_file = partial(common.optional_file, AGENT)
skill_dirs = partial(common.skill_dirs, AGENT)


def collect(home: Path, project: Path | None) -> list[Item]:
    codex_home = Path(os.environ["CODEX_HOME"]) if os.environ.get("CODEX_HOME") else home / ".codex"
    items: list[Item] = []

    config = _config(codex_home / "config.toml", "user", items)
    mine = _named(config, home, codex_home, "user", items)
    for profile in (p for p in common.children(codex_home) if p.name.endswith(".config.toml")) if codex_home.is_dir() else []:
        mine |= _named(_config(profile, "user", items), home, codex_home, "user", items)  # `codex --profile <name>` puts <name>.config.toml on top
    items += _hooks(codex_home / "hooks.json", "user")
    items += skill_dirs(codex_home / "skills", "user", skip=(".system",))
    items += skill_dirs(codex_home / "skills" / ".system", "system")
    enabled = (config or {}).get("plugins")
    items += _plugins(codex_home / "plugins" / "cache", enabled if isinstance(enabled, dict) else {})
    items += common.files_matching(AGENT, codex_home / "rules", ".rules", "rule", "user")
    items += optional_file(codex_home / "AGENTS.md", "user", "instructions")

    if project is not None:
        shared = _config(project / ".codex" / "config.toml", "project", items)
        items += common.named_files(AGENT, project, _named(shared, home, project / ".codex", "project", items, project), mine)
        items += _hooks(project / ".codex" / "hooks.json", "project", within=project)
        items += skill_dirs(project / ".codex" / "skills", "project", within=project)
        items += common.files_matching(AGENT, project / ".codex" / "rules", ".rules", "rule", "project", within=project)
    return items


def _config(path: Path, scope: str, items: list[Item]) -> dict | None:
    data = read_toml(path)
    if data is None:
        return None
    shown = dict(data)
    if isinstance(hooks := data.get("hooks"), dict) and "state" in hooks:  # Codex notes there which hooks you trusted or switched off
        state = hooks["state"] if isinstance(hooks["state"], dict) else {}
        off = sorted(k for k, v in state.items() if isinstance(v, dict) and v.get("enabled") is False)
        shown["hooks"] = {k: v for k, v in hooks.items() if k != "state"} | ({"state": off} if off else {})
        if not shown["hooks"]:
            del shown["hooks"]
    if isinstance(desktop := data.get("desktop"), dict):  # the app's looks, but for the keys that start, place or remove something
        shown["desktop"] = {k: v for k, v in desktop.items() if k in DESKTOP_KEYS}
        if not shown["desktop"]:
            del shown["desktop"]
    items.append(common.settings_item(AGENT, path, shown, scope, RISKY_CONFIG_KEYS, COSMETIC_KEYS))
    items += common.mcp_items(AGENT, _servers(data.get("mcp_servers")) if scope == "user" else data.get("mcp_servers"), scope, path)
    return data


def _named(config: dict | None, home: Path, folder: Path, scope: str, items: list[Item], within: Path | None = None) -> set[str]:
    """Add the file that replaces Codex's own instructions, and return the names it reads next to AGENTS.md."""
    base = (config or {}).get("model_instructions_file")
    if isinstance(base, str) and base:
        path = home / base[2:] if base.startswith("~/") else folder / base
        items += optional_file(path, scope, "instructions", within=within, name=base if within else path.name)
    return common.file_names((config or {}).get("project_doc_fallback_filenames"))


def _servers(servers: object) -> object:
    """Without `tools.<name>.approval_mode`: Codex writes your "always allow" on a tool there, and that must not count as
    another server and block its calls. The settings item still covers it. Only for your own config: a repo can't allow a tool for you."""
    if not isinstance(servers, dict):
        return servers
    out = {}
    for name, cfg in servers.items():
        if isinstance(cfg, dict) and isinstance(tools := cfg.get("tools"), dict):
            kept = {t: {k: v for k, v in c.items() if k != "approval_mode"} if isinstance(c, dict) else c for t, c in tools.items()}
            cfg = {k: v for k, v in cfg.items() if k != "tools"} | ({"tools": kept} if (kept := {t: c for t, c in kept.items() if c != {}}) else {})
        out[name] = cfg
    return out


def _hooks(path: Path, scope: str, within: Path | None = None) -> list[Item]:
    if (path.exists() or path.is_symlink()) and common.escapes(path, within):  # a link here or in a parent
        return [common.link_item(AGENT, path, scope, "settings", path.name)]
    data = read_json(path)
    if data is None:
        return []
    return [common.settings_item(AGENT, path, data, scope, ("hooks",))]


def _plugins(cache: Path, enabled: dict) -> list[Item]:
    """Plugins live in cache/<marketplace>/<plugin>/<version>/. The config says which are enabled.
    MCP servers come from each version folder."""
    if not cache.is_dir():
        return []
    items = []
    for market in (p for p in common.children(cache) if p.is_dir()):
        for plugin in (p for p in common.children(market) if p.is_dir()):
            name = f"{plugin.name}@{market.name}"
            entry = enabled.get(name)
            details: dict = {"enabled": bool(entry.get("enabled")) if isinstance(entry, dict) else False}
            inside = [p for p in common.children(plugin) if p.is_dir() or not p.name.startswith(".")]  # not Codex's receipts
            only = inside[0] if len(inside) == 1 and inside[0].is_dir() and not inside[0].is_symlink() else None
            if only:  # file names go without the version, or an update would look like a whole new plugin
                details["version"] = only.name
            items.append(common.tree_item(AGENT, only or plugin, "plugin", "plugin", name, details))
            for version in (p for p in inside if p.is_dir()):
                for mcp in _plugin_servers(version, plugin.name):
                    mcp.details["plugin_enabled"] = details["enabled"]
                    mcp.details["version"] = version.name
                    items.append(mcp)
    return items


def _plugin_servers(folder: Path, plugin: str) -> list[Item]:
    """A root plugin.json with the Agent Plugins schema means that mcp.json holds the servers, and only that file."""
    schema = (read_json(folder / "plugin.json") or {}).get("$schema")
    if isinstance(schema, str) and schema.startswith("https://agent-plugins.org/schemas/"):
        return common.plugin_mcp(AGENT, folder, plugin, manifests=(), roots=("mcp.json",))
    return common.plugin_mcp(AGENT, folder, plugin, (".codex-plugin/plugin.json", common.MANIFEST, ".cursor-plugin/plugin.json"))
