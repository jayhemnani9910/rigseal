"""Files git ignores inside a project: build output, caches, virtual environments. A clone and CI don't have them, so in
the repo's lock they could never match. A file that was committed all the same is not ignored for git, and counts."""

from __future__ import annotations

import os
import subprocess
from pathlib import Path

from rigseal.model import Item, tree_digest


def ignored(groups: list[tuple[Path, list[str]]]) -> set[str]:
    """Those of the paths git ignores, given per folder they belong to. Without git, or outside a repo, none."""
    groups = [g for g in groups if g[1]]
    if not groups:
        return set()
    everything = _ask_git(groups[0][0], [p for _, paths in groups for p in paths])
    if everything is not None:
        return everything
    # One path in a submodule or outside the repo makes git refuse them all: ask per folder, in the repo it is in.
    return set().union(*(_ask_git(folder, paths) or set() for folder, paths in groups))


def _ask_git(folder: Path, paths: list[str]) -> set[str] | None:
    real = {p: os.path.join(os.path.realpath(os.path.dirname(p)), os.path.basename(p)) for p in paths}  # git refuses to go through a linked folder
    git = ["git", "-C", str(folder), "-c", "core.fsmonitor=false", "check-ignore", "-z", "--stdin"]
    try:
        out = subprocess.run(git, input=b"\0".join(map(os.fsencode, real.values())), capture_output=True, timeout=30, check=False)
    except (OSError, subprocess.SubprocessError):
        return set()
    if out.returncode > 1:
        return None
    found = {os.fsdecode(p) for p in out.stdout.split(b"\0") if p}
    return {p for p, r in real.items() if r in found}


def drop_ignored(items: list[Item]) -> None:
    """Take ignored files out of the project's skill folders. If that would leave nothing, the skill is somebody's own,
    kept out of git as a whole: it stays as it is."""
    trees = {}
    for item in items:
        if item.scope == "project" and item.files and os.path.isdir(item.path):
            trees[id(item)] = {f.path: os.path.join(item.path, f.path) for f in item.files if not f.path.endswith(".git/*")}
    gone = ignored([(Path(i.path), list(trees[id(i)].values())) for i in items if id(i) in trees])
    for item in items:
        paths = trees.get(id(item), {})
        out = {name for name, path in paths.items() if path in gone}
        if out and len(out) < len(paths):
            item.files = [f for f in item.files if f.path not in out]
            item.sha256 = tree_digest(item.files)
