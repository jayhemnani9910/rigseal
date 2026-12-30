"""What git knows about a folder. Files it ignores are build output, caches, virtual environments: a clone and CI don't have
them, so in the repo's lock they could never match. One that was committed all the same is not ignored for git, and counts."""

from __future__ import annotations

import os
import subprocess
from pathlib import Path

from rigseal.model import hashing, once_per_scan


def ignored(path: Path) -> frozenset[str]:
    """Everything git ignores in the repo `path` lies in, as real paths; of a folder ignored as a whole, the folder.
    Without git, or outside a repo, nothing."""
    if not hashing():
        return frozenset()
    real = Path(os.path.realpath(path))
    top = next((f for f in (real, *real.parents) if (f / ".git").exists()), None)
    if top is None:
        return frozenset()
    args = ["ls-files", "-z", "--others", "--ignored", "--exclude-standard", "--directory"]
    return once_per_scan(str(top), lambda: frozenset(os.path.normpath(top / p) for p in _git(top, args) or ()))


def is_ignored(path: Path, project: Path) -> bool:
    """True if git ignores this file or a folder it lies in, as the path is written or where its links lead: in the
    project, or in a repo of its own inside it. A place outside the project is not asked."""
    top, real = Path(os.path.realpath(project)), Path(os.path.realpath(path.parent), path.name)
    written = top / path.relative_to(project) if path.is_relative_to(project) else real
    asked = (ignored(project), ignored(path.parent)) if real.is_relative_to(top) else (ignored(project),)
    return any(not found.isdisjoint(map(str, (at, *at.parents))) for found in asked for at in (written, real))


def tracked(project: Path, *patterns: str) -> set[str]:
    """Files git knows or would add, relative to the project. Without git, none."""
    return _git(project, ["ls-files", "-z", "--cached", "--others", "--exclude-standard", "--", *patterns]) or set()


def is_sparse(project: Path) -> bool:
    """A sparse checkout: what is missing on this disk can still be in the repo."""
    return "true" in {v.strip() for v in _git(project, ["config", "--bool", "core.sparseCheckout"], seconds=5) or ()}


def _git(folder: Path, args: list[str], seconds: int = 30) -> set[str] | None:
    """What git prints, None if it refuses. Inside a git hook, GIT_DIR and the like would point it elsewhere.
    It answers for another user's repo too, as in a container: the commands used here only read file names."""
    env = {k: v for k, v in os.environ.items() if not k.startswith("GIT_") or k.startswith("GIT_CONFIG")}
    try:
        out = subprocess.run(["git", "-C", str(folder), "-c", "core.fsmonitor=false", "-c", "safe.directory=*", *args], capture_output=True, timeout=seconds, check=False, env=env)
    except (OSError, subprocess.SubprocessError):
        return set()
    return None if out.returncode > 1 else {os.fsdecode(p) for p in out.stdout.split(b"\0") if p}
