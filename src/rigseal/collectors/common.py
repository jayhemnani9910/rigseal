"""Building blocks shared by the per-agent collectors."""

from __future__ import annotations

import os
import re
from collections.abc import Iterator
from pathlib import Path
from types import ModuleType
from urllib.parse import urlparse

from rigseal.collectors.gitignore import follow_links, ignored_in
from rigseal.model import CollectError, FileHash, Item, hash_bytes, hash_file, hash_json, hash_tree, hashing, tree_digest
from rigseal.readers import read_json


def children(folder: Path) -> list[Path]:
    """The entries of a folder, sorted. One that can't be listed is an error to show, not a crash."""
    try:
        return sorted(folder.iterdir())
    except OSError as e:
        raise CollectError(f"cannot read {folder}: {e}") from e


def escapes(path: Path, within: Path | None) -> bool:
    """True if `path` resolves outside `within` (the project), through a link at any level. Such links are not
    followed: a cloned repo could point a skill at / or at ~/.ssh."""
    if within is None:
        return False
    try:
        return not path.resolve().is_relative_to(within.resolve())
    except OSError:
        return True


def link_item(agent: str, path: Path, scope: str, kind: str, name: str) -> Item:
    """A symlink leaving the project: hashed by its target string, never read."""
    target = os.readlink(path) if path.is_symlink() else str(path.resolve())  # else a parent folder is the link
    digest = hash_bytes(b"symlink:" + target.encode(errors="surrogateescape"))
    return Item(agent, scope, kind, name, str(path), digest, [], {"link": target, "outside_project": True})


def single_file(agent: str, path: Path, scope: str, kind: str, name: str, details: dict | None = None) -> Item:
    digest = hash_file(path)
    return Item(agent, scope, kind, name, str(path), digest, [FileHash(path.name, digest)], details or {})


def optional_file(agent: str, path: Path, scope: str, kind: str, within: Path | None = None, name: str | None = None) -> list[Item]:
    if escapes(path, within):
        return [link_item(agent, path, scope, kind, name or path.name)]
    if not path.is_file():
        return []
    return [single_file(agent, path, scope, kind, name or path.name)]


def files_matching(agent: str, root: Path, suffix: str, kind: str, scope: str, within: Path | None = None) -> list[Item]:
    """One item per file under root ending in suffix, named by its relative path without the suffix."""
    if (root.is_dir() or root.is_symlink()) and escapes(root, within):  # the whole folder links out of the project
        return [link_item(agent, root, scope, kind, root.name)]
    if not root.is_dir():
        return []
    if not hashing():
        return []
    items = []
    for f in sorted(_matching(root, suffix, within)):
        name = f.relative_to(root).as_posix().removesuffix(suffix)
        if escapes(f, within):
            items.append(link_item(agent, f, scope, kind, name))
        elif f.is_file():
            items.append(single_file(agent, f, scope, kind, name))
    return items


def file_names(names: object) -> set[str]:
    """Names of files below a folder, from a config: none that leave it."""
    return {Path(n).as_posix() for n in (names if isinstance(names, list) else []) if isinstance(n, str) and Path(n).parts and not Path(n).anchor and ".." not in Path(n).parts}


def named_files(agent: str, project: Path, shared: set[str], mine: set[str]) -> list[Item]:
    """The project's instruction files. Those only your own config names are yours: teammates and CI don't look for them."""
    return [i for name in sorted(shared | mine)
            for i in optional_file(agent, project / name, "project" if name in shared else "local", "instructions", within=project, name=name)]  # fmt: skip


def below(real: str, folder: Path, path: ModuleType = os.path) -> set[str]:
    """What git ignores in a folder, as full paths in this system's own form."""
    return {path.normpath(real + p) for p in ignored_in(folder)}


def _matching(root: Path, suffix: str, within: Path | None) -> Iterator[Path]:
    """Files ending in suffix, in linked folders too, each real folder once. A linked folder outside `within` is
    given as it is; from one inside it, files git ignores are left out. A folder that can't be read is skipped: the
    agent can't read it either."""
    todo, seen, skip = [(root, os.path.realpath(root))], set(), set()
    while todo:
        folder, real = todo.pop()  # `real` is worked out along the way: resolving every path anew is slow in deep trees
        if real in seen:
            continue
        seen.add(real)
        if within and folder.is_symlink():
            skip |= below(real, Path(real))
        try:
            found = sorted(folder.iterdir())
        except OSError:
            continue
        for p in reversed(found):  # the last one added is read first: so in order of name
            at = os.path.join(real, p.name)
            if at in skip:
                continue
            if p.is_dir():
                linked = p.is_symlink()
                if linked and escapes(p, within):
                    yield p
                else:
                    todo.append((p, os.path.realpath(p) if linked else at))
            elif p.name.endswith(suffix) and (p.is_file() or p.is_symlink()):
                yield p


def settings_item(agent: str, path: Path, data: dict, scope: str, risky_keys: tuple[str, ...], ignore: tuple[str, ...] = ()) -> Item:
    """A settings file, hashed per top-level key, so a change says which one and rewriting the same settings is none.
    Keys in `ignore` only change how the agent looks, or are written by the agent all day."""
    details: dict = {"risky_keys": [k for k in risky_keys if k in data]}
    if isinstance(data.get("hooks"), dict):
        details["hook_events"] = sorted(data["hooks"])
    files = [FileHash(k, hash_json(v)) for k, v in sorted(data.items()) if k not in ignore]
    return Item(agent, scope, "settings", path.name, str(path), tree_digest(files), files, details, raw=data)


RUNNERS = ("npx", "bunx", "pnpx", "uvx")
PACKAGE = re.compile(r"(@[a-z0-9][\w.-]*/)?[a-z0-9][\w.-]*(\[[\w,-]+\])?((@|==)[\w.^~<>=*-]+)?", re.I)


def _package(command: str, args: object) -> str | None:
    """The package an `npx`/`uvx` style server runs. Args can hold secrets, so only one that comes first, or after flags
    known to take no value, and looks like a package name counts."""
    if Path(command).name.lower().removesuffix(".cmd") not in RUNNERS or not isinstance(args, list):
        return None
    rest = [str(a) for a in args]
    while rest and rest[0] in ("-y", "--yes", "-q", "--quiet", "-p", "--package", "--from"):
        rest.pop(0)
    return rest[0] if rest and PACKAGE.fullmatch(rest[0]) else None


def mcp_item(agent: str, name: str, cfg: object, scope: str, where: Path) -> Item:
    """An MCP server entry. The full config is hashed; only non-secret facts go in details."""
    details: dict = {}
    if isinstance(cfg, dict):
        url = next((cfg[k] for k in ("url", "httpUrl", "serverUrl") if k in cfg), None)  # Gemini CLI and Windsurf have their own names
        transport = cfg.get("type") or ("stdio" if "command" in cfg else "http" if url is not None else "unknown")
        details["transport"] = str(transport)
        if "command" in cfg:
            # Some configs put the whole command line here. Keep the program only: what follows can hold secrets.
            words = str(cfg["command"]).split(None, 1)
            details["command"] = (words[0] + (" ..." if len(words) > 1 else "")) if words else ""
            args = cfg.get("args")
            details["arg_count"] = len(args) if isinstance(args, list) else 0
            if package := _package(details["command"], args):
                details["package"] = package
        if url is not None:
            try:
                details["host"] = urlparse(str(url)).netloc.rpartition("@")[2]  # never the user:password part
            except ValueError:
                details["host"] = "invalid url"
        for key in ("env", "headers", "http_headers"):
            if isinstance(cfg.get(key), dict) and cfg[key]:
                details[f"{key}_keys"] = sorted(cfg[key])
    return Item(agent, scope, "mcp", name, str(where), hash_json(cfg), [], details, raw=cfg)


def mcp_items(agent: str, servers: object, scope: str, where: Path) -> list[Item]:
    if not isinstance(servers, dict):
        return []
    return [mcp_item(agent, n, c, scope, where) for n, c in sorted(servers.items())]


def tree_item(agent: str, d: Path, scope: str, kind: str, name: str, details: dict | None = None,
              ignore: frozenset[str] = frozenset()) -> Item:  # fmt: skip
    tree = hash_tree(d, ignore)
    details = dict(details or {})
    if tree.truncated:
        details["truncated"] = True
    files = [FileHash(f.path, f.sha256) for f in tree.files]  # the scan keeps the tree for other items
    return Item(agent, scope, kind, name, str(d), tree.sha256, files, details)


def skill_item(agent: str, d: Path, scope: str, kind: str = "skill", within: Path | None = None) -> Item:
    if escapes(d, within):
        return link_item(agent, d, scope, kind, d.name)
    details: dict = {"has_skill_md": (d / "SKILL.md").is_file()}
    if d.is_symlink():
        details["link"] = os.readlink(d)
    item = tree_item(agent, d, scope, kind, d.name, details)
    follow_links(item, within)
    return item


def skill_dirs(agent: str, root: Path, scope: str, skip: tuple[str, ...] = (), kind: str = "skill",
               within: Path | None = None) -> list[Item]:  # fmt: skip
    """One item per folder in root, hidden ones too. Symlinked folders are followed and their target is recorded,
    except in a project (`within`), where links leaving the project are recorded but not followed."""
    if (root.is_dir() or root.is_symlink()) and escapes(root, within):  # the whole folder links out of the project
        return [link_item(agent, root, scope, kind, root.name)]
    if not root.is_dir():
        return []
    return [
        skill_item(agent, d, scope, kind, within)
        for d in children(root)
        if d.name not in skip and (d.is_dir() or escapes(d, within))
    ]


def servers_in(path: Path) -> dict:
    """The servers in a .mcp.json-style file: under `mcpServers`, or the whole file when that wrapper is left out."""
    doc = read_json(path) or {}
    wrapped = doc.get("mcpServers")
    return wrapped if isinstance(wrapped, dict) else {n: c for n, c in doc.items() if isinstance(c, dict)}


MANIFEST = ".claude-plugin/plugin.json"


def plugin_mcp(agent: str, plugin_dir: Path, plugin: str, manifests: tuple[str, ...] = (MANIFEST,), roots: tuple[str, ...] = (".mcp.json",),
               entry: tuple[Path, dict] | None = None, scope: str = "plugin", within: Path | None = None) -> list[Item]:  # fmt: skip
    """MCP servers a plugin ships: those in its `roots` files, then what its manifest lists under `mcpServers`: a .json
    path, an inline map, or a list of those. The first of `manifests` that exists counts; without one, the marketplace's
    `entry` for the plugin does. A later server replaces an earlier one of the same name. Named `plugin:server`, as the
    agents show them. Packaged bundles (.mcpb, .dxt, URLs) are not opened: the plugin's own hash covers a bundle file."""

    def ours(path: Path) -> bool:
        return path.is_file() and not escapes(path, within)

    where, manifest = next(((plugin_dir / m, read_json(plugin_dir / m) or {}) for m in manifests if ours(plugin_dir / m)), entry or (plugin_dir, {}))
    declared = manifest.get("mcpServers")
    found: dict[str, tuple[Path, object]] = {}
    for root in (plugin_dir / r for r in roots if ours(plugin_dir / r)):
        found.update({n: (root, c) for n, c in servers_in(root).items()})
    for shape in declared if isinstance(declared, list) else [declared]:
        if isinstance(shape, dict):
            found.update({n: (where, c) for n, c in shape.items()})
        elif isinstance(shape, str) and shape.lower().endswith(".json"):
            path = (plugin_dir / shape).resolve()
            if path.is_relative_to(plugin_dir.resolve()):
                found.update({n: (path, c) for n, c in servers_in(path).items()})
    return [mcp_item(agent, f"{plugin}:{n}", c, scope, path) for n, (path, c) in sorted(found.items())]
