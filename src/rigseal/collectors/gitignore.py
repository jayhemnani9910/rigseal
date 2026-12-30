"""Files git ignores inside a project: build output, caches, virtual environments. A clone and CI don't have them, so in
the repo's lock they could never match. A file that was committed all the same is not ignored for git, and counts."""

from __future__ import annotations

import os
import subprocess
from pathlib import Path

from rigseal.model import Item, tree_digest


def ignored(project: Path, paths: list[str]) -> set[str]:
    """Those of `paths` git ignores. Without git, or outside a repo, none."""
    if not paths:
        return set()
    real = {p: os.path.join(os.path.realpath(os.path.dirname(p)), os.path.basename(p)) for p in paths}  # git refuses to go through a linked folder
    git = ["git", "-C", str(project), "-c", "core.fsmonitor=false", "check-ignore", "-z", "--stdin"]
    try:
        out = subprocess.run(git, input=b"\0".join(map(os.fsencode, real.values())), capture_output=True, timeout=30, check=False)
    except (OSError, subprocess.SubprocessError):
        return set()
    if out.returncode != 0:  # 1: nothing is ignored
        return set()
    found = {os.fsdecode(p) for p in out.stdout.split(b"\0") if p}
    return {p for p, r in real.items() if r in found}


def drop_ignored(items: list[Item], project: Path) -> None:
    """Take ignored files out of the project's skill folders. A folder that is ignored as a whole is somebody's own
    skill: it stays as it is."""
    trees = {}
    for item in items:
        if item.scope == "project" and item.files and os.path.isdir(item.path):
            trees[id(item)] = {f.path: os.path.join(item.path, f.path) for f in item.files if not f.path.endswith(".git/*")}
    gone = ignored(project, [p for paths in trees.values() for p in paths.values()] + [i.path for i in items if id(i) in trees])
    for item in items:
        paths = trees.get(id(item))
        if not paths or item.path in gone:
            continue
        kept = [f for f in item.files if paths.get(f.path) not in gone]
        if len(kept) < len(item.files):
            item.files, item.sha256 = kept, tree_digest(kept)
