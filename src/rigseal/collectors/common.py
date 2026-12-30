"""Building blocks shared by the per-agent collectors."""

from __future__ import annotations

import os
import re
from collections.abc import Callable, Iterator
from pathlib import Path
from urllib.parse import urlparse

from rigseal.collectors.gitignore import ignored, is_ignored, tracked
from rigseal.model import CollectError, FileHash, Item, Tree, hash_bytes, hash_file, hash_json, hash_tree, hashing, link_target, portable, tree_digest
from rigseal.readers import read_json


def children(folder: Path) -> list[Path]:
    """The entries of a folder, sorted. One that can't be listed is an error to show, not a crash."""
    try:
        return sorted(folder.iterdir())
    except OSError as e:
        raise CollectError(f"cannot read {folder}: {e}") from e


def elsewhere(path: Path, top: Path) -> bool:
    r"""A file on another Windows machine (\\host\share), unless `top` lies there too. A repo could name one, and only
    looking at it would sign the user in there."""
    drive = os.path.splitdrive(path)[0].casefold()  # always empty on other systems
    return drive.startswith(("\\\\", "//")) and drive != os.path.splitdrive(top)[0].casefold()


def escapes(path: Path, within: Path | None) -> bool:
    """True if `path` resolves outside `within` (the project), through a link at any level. Such links are not
    followed: a cloned repo could point a skill at / or at ~/.ssh."""
    if within is None:
        return False
    if elsewhere(path, within):
        return True
    try:
        return not path.resolve().is_relative_to(within.resolve())
    except OSError:
        return True


def link_item(agent: str, path: Path, scope: str, kind: str, name: str, target: str | None = None) -> Item:
    """A symlink leaving the project: hashed by its target string, never read."""
    if target is None:
        target = link_target(path) if path.is_symlink() else portable(str(path.resolve()))  # else a parent folder is the link
    digest = hash_bytes(b"symlink:" + target.encode(errors="surrogateescape"))
    return Item(agent, scope, kind, name, str(path), digest, [], {"link": target, "outside_project": True})


def single_file(agent: str, path: Path, scope: str, kind: str, name: str, details: dict | None = None) -> Item:
    digest = hash_file(path)
    return Item(agent, scope, kind, name, str(path), digest, [FileHash(path.name, digest)], details or {})


def optional_file(agent: str, path: Path, scope: str, kind: str, within: Path | None = None, name: str | None = None) -> list[Item]:
    if within and elsewhere(path, within):
        return [link_item(agent, path, scope, kind, name or path.name, target=portable(str(path)))]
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


def _matching(root: Path, suffix: str, within: Path | None) -> Iterator[Path]:
    """Files ending in suffix, in linked folders too, each real folder once. A linked folder outside `within` is
    given as it is; from one inside it, files git ignores are left out. A folder that can't be read is skipped: the
    agent can't read it either."""
    links = lambda real: ignored(Path(real)) if within else frozenset()  # noqa: E731
    start = os.path.realpath(root)
    todo, seen = [(root, start, links(start) if root.is_symlink() else frozenset())], set()
    while todo:
        folder, real, skip = todo.pop()  # `real` is worked out along the way: resolving every path anew is slow in deep trees
        if real in seen:
            continue
        seen.add(real)
        try:
            found = sorted(folder.iterdir())
        except OSError:
            continue
        for p in reversed(found):  # the last one added is read first: so in order of name
            at = os.path.join(real, p.name)
            if at in skip:
                continue
            if p.is_dir():
                if not p.is_symlink():
                    todo.append((p, at, skip))
                elif escapes(p, within):
                    yield p
                else:
                    todo.append((p, target := os.path.realpath(p), links(target)))
            elif p.name.endswith(suffix) and (p.is_file() or p.is_symlink()):
                yield p


def settings_item(agent: str, path: Path, data: dict, scope: str, risky_keys: tuple[str, ...], ignore: tuple[str, ...] = ()) -> Item:
    """A settings file, hashed per top-level key, so a change says which one and rewriting the same settings is none.
    Keys in `ignore` only change how the agent looks, or are written by the agent all day."""
    details: dict = {"risky_keys": [k for k in risky_keys if k in data]}
    if isinstance(data.get("hooks"), dict):
        details["hook_events"] = sorted(data["hooks"])
    if any("\0" in k for k in data):  # tree_digest puts one between a name and its hash: two files could look the same
        raise CollectError(f"{path} has a key with a NUL character in it")
    files = [FileHash(k, hash_json(v)) for k, v in sorted(data.items()) if k not in ignore]
    return Item(agent, scope, "settings", path.name, str(path), tree_digest(files), files, details, raw=data)


RUNNERS = ("npx", "bunx", "pnpx", "uvx")
PACKAGE = re.compile(r"(@[a-z0-9][\w.-]*/)?[a-z0-9][\w.-]*(\[[\w,-]+\])?((@|==)[\w.^~<>=*-]+)?", re.I)


def _package(command: str, args: object) -> str | None:
    """The package an `npx`/`uvx` style server runs. Args can hold secrets, so only one that comes first, or after flags
    known to take no value, and looks like a package name counts. None if a second package follows."""
    runner = Path(command).name.lower().removesuffix(".cmd")
    if runner not in RUNNERS or not isinstance(args, list):
        return None
    rest, valued = [str(a) for a in args], ("-p", "--python") if runner == "uvx" else ("--prefix",)
    flags, listed = ("-p", "--package"), False
    known, i = ("-y", "--yes", "-q", "--quiet", "--from", *flags, *valued), 0
    while i < len(rest) and rest[i] in known:
        listed = rest[i] in flags and rest[i] not in valued  # then more can follow; after a bare name, flags are the server's own
        i += 2 if rest[i] in valued else 1
    rest = rest[i:]
    return rest[0] if rest and PACKAGE.fullmatch(rest[0]) and not (listed and rest[1:2] and rest[1] in flags) else None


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
            if words and (variable := re.match(r"(\$env:)?\w+\+?=", words[0])):  # TOKEN=... in front of the program
                words[0] = variable[0]
            details["command"] = (words[0] + (" ..." if len(words) > 1 else "")) if words else ""
            args = cfg.get("args")
            details["arg_count"] = len(args) if isinstance(args, list) else 0
            if package := _package(details["command"], args):
                details["package"] = package
        if url is not None:
            try:
                parsed = urlparse(str(url))
                details["host"] = parsed.netloc.rpartition("@")[2]  # never the user:password part
                if "@" in parsed.path + parsed.query + parsed.fragment:
                    _ = parsed.port  # raises when a / in the password cut the address short, so that part of it stands here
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


# In the repo of a plugin somebody works on, but no part of it: what rigseal writes after hashing it, and Claude Code's worktrees.
OWN_FILES = ("rigseal.lock", "rigseal.lock.sig", ".claude/worktrees")


def tree_item(agent: str, d: Path, scope: str, kind: str, name: str, details: dict | None = None,
              skip: tuple[str, ...] = (), shared: bool = False) -> Item:  # fmt: skip
    """A folder as one item. `skip` names bookkeeping at its top. Of a `shared` one, which others get through git, files
    git ignores don't count, unless there are no others: then they are the skill or plugin."""
    own = frozenset(os.path.join(os.path.realpath(d), *s.split("/")) for s in skip)
    left = ignored(d) if shared else frozenset()
    tree = hash_tree(d, own | left if own else left)
    if shared and _empty(tree):
        tree = hash_tree(d, own)
    details = dict(details or {})
    if tree.truncated:
        details["truncated"] = True
    files = [FileHash(f.path, f.sha256) for f in tree.files]  # the scan keeps the tree for other items
    return Item(agent, scope, kind, name, str(d), tree.sha256, files, details)


def _empty(tree: Tree) -> bool:
    """Nothing but what git itself uses."""
    return all(f.path.endswith(".git/*") or f.path == ".gitignore" for f in tree.files)


def skill_item(agent: str, d: Path, scope: str, kind: str = "skill", within: Path | None = None) -> Item:
    if escapes(d, within):
        return link_item(agent, d, scope, kind, d.name)
    details: dict = {"has_skill_md": (d / "SKILL.md").is_file()}
    if d.is_symlink():
        details["link"] = link_target(d)
    shared = within is not None and not (details["has_skill_md"] and is_ignored(d / "SKILL.md", within))  # else it is your own, and all of it counts
    item = tree_item(agent, d, scope, kind, d.name, details, shared=shared)
    _follow_links(item, within, shared)
    return item


def _deleted(d: Path, project: Path) -> bool:
    """A project's skill that is gone, though its folder stayed: git keeps no empty folders, and leaves what it ignores."""
    names = {p.name.lower() for p in children(d)}
    if "skill.md" in names or (d / MANIFEST).is_file() or (d.is_symlink() and not names):  # git keeps a link to an empty folder
        return False
    return is_ignored(d, project) or _empty(hash_tree(d, ignored(d)))


def _follow_links(item: Item, within: Path | None, shared: bool) -> None:
    """A link inside a skill counts with what it points at, not only by its target's name. Only one level deep, and in a
    project (`within`) only when it stays inside, and in a `shared` skill only what git has. A target in the skill's own folder is hashed there
    already, and one the skill lies in would hold the lock itself."""
    root, changed = os.path.realpath(item.path), False
    for f in item.files:
        path = Path(item.path, f.path)
        if not path.is_symlink():
            continue
        real = Path(os.path.realpath(path))
        if real.is_relative_to(root) or Path(root).is_relative_to(real) or escapes(real, within) or (shared and within and is_ignored(real, within)):
            continue
        if real.is_dir():
            tree = hash_tree(real, ignored(real) if shared else frozenset())
            content = tree.sha256
            if tree.truncated:
                item.details["truncated"] = True
        elif real.is_file():
            content = hash_file(real)
        else:
            continue
        f.sha256, changed = hash_bytes(f"{f.sha256} {content}".encode()), True
    if changed:
        item.sha256 = tree_digest(item.files)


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
        if d.name not in skip and (escapes(d, within) or (d.is_dir() and not (within and hashing() and _deleted(d, within))))
    ]


def package_skills(project: Path, folder: str, collect: Callable[[Path], list[Item]]) -> list[Item]:
    """Skills in the packages of a monorepo (`packages/api/.claude/skills`): a session started at the top loads them once
    the agent works on files there. `collect` reads one skills folder."""
    if not hashing():
        return []
    # git lists a link, not what is behind it: the folder itself or one above it can be the link.
    found = tracked(project, f":(glob)*/**/{folder}/skills/**", f":(glob)*/**/{folder}/skills", f":(glob)*/**/{folder}")
    packages = {(p + "/").split(f"/{folder}/", 1)[0] for p in found if not p.startswith(f"{folder}/")}
    items = []
    for package in sorted(packages):
        for item in collect(project / package / folder / "skills"):
            item.name = f"{package}/{item.name}"
            items.append(item)
    return items


def servers_in(path: Path) -> dict:
    """The servers in a .mcp.json-style file: under `mcpServers`, or, when that wrapper is left out, each entry that is one.
    Visual Studio's own .mcp.json has them under `servers`: not for the agents here."""
    doc = read_json(path) or {}
    wrapped = doc.get("mcpServers")
    return wrapped if isinstance(wrapped, dict) else {n: c for n, c in doc.items() if isinstance(c, dict) and ("command" in c or "url" in c)}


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
        if isinstance(shape, str) and elsewhere(plugin_dir / shape, plugin_dir):
            continue
        if isinstance(shape, dict):
            found.update({n: (where, c) for n, c in shape.items()})
        elif isinstance(shape, str) and shape.lower().endswith(".json"):
            path = (plugin_dir / shape).resolve()
            if path.is_relative_to(plugin_dir.resolve()):
                found.update({n: (path, c) for n, c in servers_in(path).items()})
    return [mcp_item(agent, f"{plugin}:{n}", c, scope, path) for n, (path, c) in sorted(found.items())]
