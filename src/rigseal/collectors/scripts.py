"""The local scripts that MCP servers, hooks and other settings run, one item each.

One rule: a word in a command that names a script inside the project (for project config) or inside your home folder (for
your own config). A shell line is not understood, only cut into pieces: a script too many does no harm, one too few would
change unseen. What the script imports or calls in turn is not followed."""

from __future__ import annotations

import json
import os
import re
import shlex
from collections.abc import Iterator
from dataclasses import replace
from itertools import product
from pathlib import Path

from rigseal.capabilities import CODE_SUFFIXES, SHELL_SUFFIXES
from rigseal.collectors import common
from rigseal.collectors.gitignore import is_ignored
from rigseal.model import Item

SUFFIXES = SHELL_SUFFIXES | CODE_SUFFIXES
COMMAND_KEYS = {"command", "commandWindows", "command_windows", "bash", "powershell", "windows", "linux", "osx", "exec", "args"}  # in hooks, over all agents
HELPERS = (
    "statusLine", "subagentStatusLine", "fileSuggestion", "apiKeyHelper", "awsAuthRefresh", "awsCredentialExport", "gcpAuthRefresh",
    "otelHeadersHelper", "notify",
)  # fmt: skip
PROJECT_VARS = re.compile(
    r"\$\(git rev-parse --show-toplevel[^()]*\)|\$\{workspaceFolder\}|\$(PWD|(CLAUDE|GEMINI|CURSOR|DEVIN)_PROJECT_DIR)\b"
    r"|\$\{(PWD|(CLAUDE|GEMINI|CURSOR|DEVIN)_PROJECT_DIR)(:-[^{}]*)?\}"
)
# Any other variable, or command in $() or backticks, in front of a path.
OTHER_VARS = re.compile(r"(\$env:\w+|\$\w+|\$\{(?!(CLAUDE_PROJECT_DIR|HOME)\})[^{}]*(\{[^{}]*\}[^{}]*)*\}|\$\([^()]*\)|`[^`]*`)(?=[/\\])")
HOME_VARS = re.compile(r"\$(\{)?HOME(?(1)\}|\b)|\$\{(env:HOME|userHome)\}")


def script_items(items: list[Item], home: Path, project: Path | None) -> list[Item]:
    folders = {Path(i.path) for i in items if i.kind in ("skill", "plugin")}  # hashed whole already
    found: dict[tuple[str, str, str], Item] = {}
    for item in (part for item in items for part in _portable(item, project)):
        root = home if item.scope == "user" else project
        if root is None or item.scope not in ("user", "project", "local") or item.kind not in ("mcp", "settings"):
            continue
        # In your own config a project variable names another file in every project, so it stays as written.
        here = None if item.scope == "user" else project
        tops = [t for t in ((project, home) if item.scope == "local" else (root,)) if t]
        for words, base in _commands(item, root, home, here):
            # A command can name the folder it starts in: `cd x && ./y.sh`, `uv --directory x run y.py`.
            bases = [base, *(d for w in words if (d := _folder(w, base, tops, home, here)))]
            # Which folder it really starts in is not known: a name found in two of them counts in both.
            for word, start in product(words, bases):
                path, top = next(((p, t) for t in tops if (p := _script(word, start, t, home, here))), (None, root))
                if path is None or not folders.isdisjoint(path.parents):
                    continue
                if item.scope == "user" and path.name == "rigseal":  # the hook setup adds
                    continue
                name = ("~/" if top == home else "") + path.relative_to(top).as_posix()
                key = (item.agent, item.scope, name)
                if key not in found and not (item.scope == "local" and (item.agent, "project", name) in found and top == project):
                    outside = item.scope == "project" and common.escapes(path, top)
                    make = common.link_item if outside else common.single_file
                    found[key] = make(item.agent, path, item.scope, "script", name)
    return [i for i in found.values() if i.scope != "project" or not (project and is_ignored(Path(i.path), project))]


def _portable(item: Item, project: Path | None) -> list[Item]:
    """A project's config can name a script by a path only this machine has. In a clone, a worktree and CI it names none
    of the project's files, so what is found through that path is yours: looked for a second time, as `local`."""
    here = json.dumps(str(project))[1:-1]
    if item.scope != "project" or item.kind not in ("mcp", "settings") or here not in (text := json.dumps(item.raw, default=str)):
        return [item]
    return [replace(item, raw=json.loads(text.replace(here, "/not-on-this-machine"))), replace(item, scope="local")]


def _commands(item: Item, root: Path, home: Path, project: Path | None) -> Iterator[tuple[list[str], Path]]:
    """(its words, the folder they are relative to) for every command in the item."""
    raw = item.raw if isinstance(item.raw, dict) else {}
    if item.kind == "mcp":
        commands = [(list(_strings({k: raw.get(k) for k in ("command", "args")}, True)), _start(raw, root, home, project))]
    else:
        base = Path(item.path).parent if item.scope == "user" else root
        # Devin's own hook file is the hooks object itself.
        commands = [([c], start) for c, start in _hooks(raw if item.name == "hooks.v1.json" else raw.get("hooks"), base, home, project)]
        commands += [(list(_strings(raw.get(k), not isinstance(raw.get(k), dict))), base) for k in HELPERS]
        if isinstance(tools := raw.get("tools"), dict):  # Gemini CLI
            commands += [(list(_strings(tools.get(k), True)), base) for k in ("discoveryCommand", "callCommand")]
    for command, base in commands:
        yield list(dict.fromkeys(w for part in command for w in (part, *_split(part)))), base


def _start(entry: dict, base: Path, home: Path, project: Path | None) -> Path:
    """The folder a server or hook starts in."""
    cwd = entry.get("cwd", entry.get("working_directory"))
    return base / _expand(cwd, home, project) if isinstance(cwd, str) else base


def _hooks(value: object, base: Path, home: Path, project: Path | None) -> Iterator[tuple[str, Path]]:
    """The commands under COMMAND_KEYS, each with the folder it starts in, and the usual one: the hook can name a folder
    that is only on another machine."""
    if isinstance(value, dict):
        starts = dict.fromkeys((_start(value, base, home, project), base))
        for k, v in value.items():
            if k in COMMAND_KEYS:
                yield from product(_strings(v, True), starts)
            else:
                yield from _hooks(v, base, home, project)
    elif isinstance(value, list):
        for v in value:
            yield from _hooks(v, base, home, project)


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
    words = [w for word in _lex(command) for w in ([word, *_lex(word)] if " " in word else [word])]
    # Every piece between spaces, quotes and signs, too. What an unknown variable holds is taken to be the folder it starts in.
    pieces = re.split(r"[\s\"'`;|&<>()=,]+", OTHER_VARS.sub(".", command))
    return [*words, *(p.replace("\\", "/") for p in pieces if p)]


def _lex(line: str) -> list[str]:
    if len(line) > 20_000:  # nobody's command; shlex would take minutes
        return line.split()
    lexer = shlex.shlex(line, posix=os.name != "nt", punctuation_chars=";&|<>()")
    lexer.whitespace_split, lexer.commenters = True, ""
    try:
        return [w.strip("\"'") for w in lexer]
    except ValueError:  # an unclosed quote
        return line.split()


def _expand(word: str, home: Path, project: Path | None) -> str:
    word = HOME_VARS.sub(lambda _: str(home), word)
    if project:
        word = PROJECT_VARS.sub(lambda _: str(project), word)
    return str(home) + word[1:] if word.startswith("~/") else word


def _folder(word: str, base: Path, tops: list[Path], home: Path, project: Path | None) -> Path | None:
    try:
        path = Path(os.path.normpath(base / _expand(word, home, project)))
        return path if path != base and any(path.is_relative_to(t) for t in tops) and path.is_dir() else None
    except (OSError, ValueError):
        return None


def _script(word: str, base: Path, top: Path, home: Path, project: Path | None) -> Path | None:
    """The script a word names, if it is one inside `top`. One nobody may read can't run either, so it counts as gone."""
    try:
        path = Path(os.path.normpath(base / _expand(word, home, project)))
        if not path.is_relative_to(top):
            path = path.resolve()  # the config may spell the folder through a link
        if not path.is_relative_to(top) or not path.is_file():
            return None
        known, outside = path.suffix.lower() in SUFFIXES, common.escapes(path, top)
        if outside:  # a program linked from elsewhere, as in .venv/bin, has no such suffix
            return path if known and os.access(path, os.R_OK) else None
        with path.open("rb") as f:
            return path if known or f.read(2) == b"#!" else None
    except (OSError, ValueError):  # not a path at all
        return None
