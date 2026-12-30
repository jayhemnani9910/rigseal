"""The local scripts that MCP servers, hooks and other settings run, one item each.

One rule: a word in a command that names a script inside the project (for project config) or inside your home folder (for
your own config). What the script imports or calls in turn is not followed."""

from __future__ import annotations

import os
import re
import shlex
import subprocess
from collections.abc import Iterator
from pathlib import Path

from rigseal.capabilities import CODE_SUFFIXES, SHELL_SUFFIXES
from rigseal.collectors import common
from rigseal.model import Item

SUFFIXES = SHELL_SUFFIXES | CODE_SUFFIXES
COMMAND_KEYS = {"command", "bash", "powershell", "windows", "linux", "osx", "exec", "args"}  # in hooks, over all agents
HELPERS = ("statusLine", "apiKeyHelper", "awsAuthRefresh", "awsCredentialExport", "otelHeadersHelper", "notify")
PROJECT_VARS = re.compile(r"\$\(git rev-parse --show-toplevel\)|\$\{workspaceFolder\}|\$(\{)?(CLAUDE|GEMINI|CURSOR)_PROJECT_DIR(?(1)\}|\b)")
HOME_VARS = re.compile(r"\$(\{)?HOME(?(1)\}|\b)|\$\{(env:HOME|userHome)\}")


def script_items(items: list[Item], home: Path, project: Path | None) -> list[Item]:
    folders = [Path(i.path) for i in items if i.kind in ("skill", "plugin")]  # hashed whole already
    found: dict[tuple[str, str, str], Item] = {}
    for item in items:
        root = home if item.scope == "user" else project
        if root is None or item.scope not in ("user", "project", "local") or item.kind not in ("mcp", "settings"):
            continue
        for word, base in _words(item, root):
            for top in (project, home) if item.scope == "local" else (root,):
                path = _script(word, base, top, home, project)
                if path is None or any(path.is_relative_to(f) for f in folders):
                    continue
                name = ("~/" if top == home else "") + path.relative_to(top).as_posix()
                if item.scope == "user" and path.name == "rigseal":  # the hook setup adds
                    continue
                key = (item.agent, item.scope, name)
                if key not in found:
                    outside = item.scope == "project" and common.escapes(path, top)
                    make = common.link_item if outside else common.single_file
                    found[key] = make(item.agent, path, item.scope, "script", name)
                break
    ignored = _git_ignored(project, [i.path for i in found.values() if i.scope == "project"]) if project else set()
    return [i for i in found.values() if i.path not in ignored]


def _words(item: Item, root: Path) -> Iterator[tuple[str, Path]]:
    """(word, folder it is relative to) for every command in the item."""
    raw = item.raw if isinstance(item.raw, dict) else {}
    if item.kind == "mcp":
        cwd = raw.get("cwd")
        base = root / _expand(cwd, root, root) if isinstance(cwd, str) else root
        commands = _strings({k: raw.get(k) for k in ("command", "args")}, True)
    else:
        base = Path(item.path).parent if item.scope == "user" else root
        commands = [*_strings(raw.get("hooks"), False)]
        for key in HELPERS:
            commands += _strings(raw.get(key), not isinstance(raw.get(key), dict))
    for command in commands:
        for word in {command: None, **dict.fromkeys(_split(command))}:
            yield word, base


def _strings(value: object, inside: bool) -> Iterator[str]:
    """The strings under COMMAND_KEYS, or all of them once `inside` one."""
    if isinstance(value, str):
        if inside:
            yield value
    elif isinstance(value, dict):
        for k, v in value.items():
            yield from _strings(v, inside or k in COMMAND_KEYS)
    elif isinstance(value, list):
        for v in value:
            yield from _strings(v, inside)


def _split(command: str) -> list[str]:
    """The words of a shell line, and of a line quoted inside it (`bash -c "python x.py"`)."""
    # A path that is filled in can have spaces: keep it one word until after the split.
    command = HOME_VARS.sub("${HOME}", PROJECT_VARS.sub("${CLAUDE_PROJECT_DIR}", command))
    lexer = shlex.shlex(command, posix=os.name != "nt", punctuation_chars=";&|<>()")
    lexer.whitespace_split, lexer.commenters = True, ""
    try:
        words = [w.strip("\"'") for w in lexer]
    except ValueError:  # an unclosed quote
        words = command.split()
    return [w for word in words for w in ([word, *word.split()] if " " in word else [word])]


def _expand(word: str, home: Path, project: Path | None) -> str:
    word = HOME_VARS.sub(lambda _: str(home), word)
    if project:
        word = PROJECT_VARS.sub(lambda _: str(project), word)
    return str(home) + word[1:] if word.startswith("~/") else word


def _script(word: str, base: Path, top: Path | None, home: Path, project: Path | None) -> Path | None:
    """The script a word names, if it is one inside `top`."""
    if top is None or len(word) > 4096:
        return None
    try:
        path = Path(os.path.normpath(base / _expand(word, home, project)))
        if not path.is_relative_to(top):
            path = path.resolve()  # the config may spell the folder through a link
        if not path.is_relative_to(top) or not path.is_file():
            return None
        if path.suffix.lower() in SUFFIXES:
            return path
        if common.escapes(path, top):
            return None  # a program linked from elsewhere, as in .venv/bin
        with path.open("rb") as f:
            return path if f.read(2) == b"#!" else None
    except (OSError, ValueError):  # not a path at all
        return None


def _git_ignored(project: Path, paths: list[str]) -> set[str]:
    """Build output and virtual environments differ per machine, and CI doesn't have them. Without git, nothing is left out."""
    if not paths:
        return set()
    git = ["git", "-C", str(project), "-c", "core.fsmonitor=false", "check-ignore", "-z", "--stdin"]
    try:
        out = subprocess.run(git, input="\0".join(paths).encode(errors="surrogateescape"), capture_output=True, timeout=10, check=False)
    except (OSError, subprocess.SubprocessError):
        return set()
    return {os.fsdecode(p) for p in out.stdout.split(b"\0") if p}
