"""Collect what Gemini CLI loads: settings.json (MCP servers, hooks), extensions, skills, commands, agents, policies, GEMINI.md."""

from __future__ import annotations

import os
import sys
from pathlib import Path

from rigseal.collectors import common
from rigseal.model import Item
from rigseal.readers import read_json

AGENT = "gemini-cli"

# Settings that can run code, widen permissions, switch hooks off or redirect traffic.
RISKY_SETTINGS_KEYS = (
    "hooks",
    "hooksConfig",
    "mcp",
    "tools",
    "general",
    "security",
    "policyPaths",
    "adminPolicyPaths",
    "context",
    "telemetry",
    "advanced",
    "agents",
    "experimental",
)
COSMETIC_KEYS = ("$schema", "ui", "theme", "model")


def gemini_dir(home: Path) -> Path:
    """GEMINI_CLI_HOME stands in for the home folder; `.gemini` is still added to it."""
    return (Path(os.environ["GEMINI_CLI_HOME"]) if os.environ.get("GEMINI_CLI_HOME") else home) / ".gemini"


def _system_files() -> list[Path]:
    if sys.platform == "darwin":
        folder = Path("/Library/Application Support/GeminiCli")
    elif sys.platform == "win32":
        folder = Path(r"C:\ProgramData\gemini-cli")
    else:
        folder = Path("/etc/gemini-cli")
    main = Path(os.environ.get("GEMINI_CLI_SYSTEM_SETTINGS_PATH") or folder / "settings.json")
    return [Path(os.environ.get("GEMINI_CLI_SYSTEM_DEFAULTS_PATH") or main.parent / "system-defaults.json"), main]


def collect(home: Path, project: Path | None) -> list[Item]:
    items: list[Item] = []
    user = gemini_dir(home)
    context = {"GEMINI.md"}
    mine = set(context)  # without the project's names: they must not change what your own lock holds

    for path in _system_files():
        mine |= _settings(path, "system", items)
    mine |= _settings(user / "settings.json", "user", items)
    items += _folders(user, "user")
    items += common.files_matching(AGENT, user / "policies", ".toml", "rule", "user")
    for name in sorted(mine):
        items += common.optional_file(AGENT, user / name, "user", "instructions", name=name)
    items += _extensions(user / "extensions")

    if project is not None:
        root = project / ".gemini"
        context |= _settings(root / "settings.json", "project", items)
        items += _folders(root, "project", within=project)
        items += common.named_files(AGENT, project, context, mine)
    return items


def _folders(root: Path, scope: str, within: Path | None = None) -> list[Item]:
    return [
        *common.skill_dirs(AGENT, root / "skills", scope, within=within),
        *common.files_matching(AGENT, root / "commands", ".toml", "command", scope, within=within),
        *common.files_matching(AGENT, root / "agents", ".md", "agent", scope, within=within),
    ]


def _settings(path: Path, scope: str, items: list[Item]) -> set[str]:
    """Add the settings file and its servers. Returns the names it gives to instruction files (`context.fileName`)."""
    data = read_json(path)
    if data is None:
        return set()
    shown = dict(data)
    if isinstance(ide := data.get("ide"), dict) and "hasSeenNudge" in ide:  # Gemini CLI's note that you answered a question
        shown["ide"] = {k: v for k, v in ide.items() if k != "hasSeenNudge"}
        if not shown["ide"]:
            del shown["ide"]
    items.append(common.settings_item(AGENT, path, shown, scope, RISKY_SETTINGS_KEYS, COSMETIC_KEYS))
    servers = data.get("mcpServers")
    servers = dict(servers) if isinstance(servers, dict) else {}
    mcp, context = data.get("mcp"), data.get("context")
    if isinstance(mcp, dict) and mcp.get("serverCommand"):  # a server named `mcp`, in place of any other of that name
        servers["mcp"] = {"command": mcp["serverCommand"]}
    items += common.mcp_items(AGENT, servers, scope, path)
    names = context.get("fileName") if isinstance(context, dict) else None
    return common.file_names(names if isinstance(names, list) else [names])


def _extensions(root: Path) -> list[Item]:
    """extensions/<name>/gemini-extension.json. A linked extension holds only a note that says where its files are."""
    if not root.is_dir():
        return []
    items = []
    for d in (p for p in common.children(root) if p.is_dir()):
        details, linked = {}, False
        note = read_json(d / ".gemini-extension-install.json") or {}
        source = note.get("source")
        if note.get("type") == "link" and isinstance(source, str) and Path(source).is_absolute():
            details["link"], linked = source, True
            if not Path(source).is_dir():
                continue  # Gemini CLI can't load it either
            d = Path(source)
        manifest = read_json(d / "gemini-extension.json")
        if manifest is None:
            continue
        name = str(manifest.get("name") or d.name)
        details["version"] = manifest.get("version")
        items.append(common.tree_item(AGENT, d, "plugin", "plugin", name, details, common.OWN_FILES if linked else (), shared=linked))
        servers = manifest.get("mcpServers")
        servers = {f"{name}:{n}": c for n, c in servers.items()} if isinstance(servers, dict) else {}
        items += common.mcp_items(AGENT, servers, "plugin", d / "gemini-extension.json")
    return items
