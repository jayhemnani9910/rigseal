"""Files git ignores inside a project: build output, caches, virtual environments. A clone and CI don't have them, so in
the repo's lock they could never match. A file that was committed all the same is not ignored for git, and counts."""

from __future__ import annotations

import os
import subprocess
from pathlib import Path

from rigseal.model import FileHash, Item, hash_bytes, hash_file, hash_tree, tree_digest


def ignored(project: Path, groups: list[tuple[Path, list[str]]]) -> set[str]:
    """Those of the paths git ignores, given per folder they belong to. Without git, or outside a repo, none."""
    groups = [g for g in groups if g[1]]
    if not groups:
        return set()
    everything = _ask_git(project, [p for _, paths in groups for p in paths])
    if everything is not None:
        return everything
    # One path in a submodule or outside the repo makes git refuse them all: ask per folder, in the repo it is in.
    return set().union(*(_ask_git(folder, paths) or set() for folder, paths in groups))


def ignored_in(folder: Path) -> frozenset[str]:
    """What git ignores inside a folder, in the form `hash_tree` skips: `/path` from that folder."""
    found = _git(folder, ["ls-files", "-z", "--others", "--ignored", "--exclude-standard", "--directory"]) or set()
    return frozenset("/" + p.rstrip("/") for p in found)


def tracked(project: Path, *patterns: str) -> set[str]:
    """Files git knows or would add, relative to the project. Without git, none."""
    return _git(project, ["ls-files", "-z", "--cached", "--others", "--exclude-standard", "--", *patterns]) or set()


def left_out(project: Path, paths: list[str]) -> set[str]:
    """Those of the paths (files or folders) that a sparse checkout keeps off this disk."""
    absent = [p for p in paths if p and not Path(p).anchor and ".." not in Path(p).parts and not os.path.lexists(project / p)]  # git refuses all for one outside
    listed = _git(project, ["--literal-pathspecs", "ls-files", "-z", "-t", "--", *absent]) or set() if absent else set()
    skipped = [f[2:] for f in listed if f.startswith("S ")]
    return {p for p in absent if any(f == p or f.startswith(p + "/") for f in skipped)}


def follow_links(item: Item, within: Path | None) -> None:
    """A link inside a skill counts with what it points at, not only by its target's name. Only one level deep, and in a
    project (`within`) only when it stays inside. A target in the skill's own folder is hashed there already, and one the
    skill lies in would hold the lock itself."""
    root, changed = os.path.realpath(item.path), False
    for f in item.files:
        path = Path(item.path, f.path)
        if not path.is_symlink():
            continue
        real = Path(os.path.realpath(path))
        if real.is_relative_to(root) or Path(root).is_relative_to(real) or (within and not real.is_relative_to(os.path.realpath(within))):
            continue
        if real.is_dir():
            tree = hash_tree(real, ignored_in(real) if within else frozenset())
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


def _ask_git(folder: Path, paths: list[str]) -> set[str] | None:
    real = {p: os.path.join(os.path.realpath(os.path.dirname(p)), os.path.basename(p)) for p in paths}  # git refuses to go through a linked folder
    found = _git(folder, ["check-ignore", "-z", "--stdin"], b"\0".join(map(os.fsencode, real.values())))
    return None if found is None else {p for p, r in real.items() if r in found}


def _git(folder: Path, args: list[str], stdin: bytes = b"") -> set[str] | None:
    """The paths git prints, None if it refuses. Inside a git hook, GIT_DIR and the like would point it elsewhere.
    It answers for another user's repo too, as in a container: the commands used here only read file names."""
    env = {k: v for k, v in os.environ.items() if not k.startswith("GIT_") or k.startswith("GIT_CONFIG")}
    try:
        out = subprocess.run(["git", "-C", str(folder), "-c", "core.fsmonitor=false", "-c", "safe.directory=*", *args], input=stdin, capture_output=True, timeout=30, check=False, env=env)
    except (OSError, subprocess.SubprocessError):
        return set()
    return None if out.returncode > 1 else {os.fsdecode(p) for p in out.stdout.split(b"\0") if p}


def drop_ignored(items: list[Item], project: Path) -> None:
    """Take ignored files out of the project's skill folders. If that would leave nothing, the skill is somebody's own,
    kept out of git as a whole: it stays as it is."""
    # Git keeps no empty folders: a skill without a single file was deleted. One that links elsewhere has no files either.
    items[:] = [i for i in items if i.scope != "project" or i.kind != "skill" or i.files or "link" in i.details]
    trees = {}
    for item in items:
        if item.scope == "project" and item.details.get("truncated"):  # don't let ignored files use up the limit
            tree = hash_tree(Path(item.path), ignored_in(Path(item.path)))  # nothing to skip: the same scan again, from memory
            if any(not f.path.endswith(".git/*") for f in tree.files):
                item.files, item.sha256 = [FileHash(f.path, f.sha256) for f in tree.files], tree.sha256
                if not tree.truncated:
                    del item.details["truncated"]
                follow_links(item, project)  # can set it again
        if item.scope == "project" and item.files and os.path.isdir(item.path):
            trees[id(item)] = {f.path: os.path.join(item.path, f.path) for f in item.files if not f.path.endswith(".git/*")}
    gone = ignored(project, [(Path(i.path), list(trees[id(i)].values())) for i in items if id(i) in trees])
    for item in list(items):
        paths = trees.get(id(item), {})
        out = {name for name, path in paths.items() if path in gone}
        if out and len(out) == len(paths) and item.kind == "skill" and "skill.md" not in map(str.lower, paths):
            items.remove(item)  # the skill was deleted, and what Python left behind keeps the folder
        elif out and len(out) < len(paths):
            item.files = [f for f in item.files if f.path not in out]
            item.sha256 = tree_digest(item.files)
