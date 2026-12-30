"""The local scripts that MCP servers, hooks and other settings run, one item each.

One rule: a word in a command that names a script inside the project (for project config) or inside your home folder (for
your own config). A shell line is not understood, only cut into pieces: a script too many does no harm, one too few would
change unseen. What the script imports or calls in turn is not followed."""

from __future__ import annotations

import os
import re
import shlex
from collections import Counter
from collections.abc import Iterator
from itertools import product
from pathlib import Path

from rigseal.capabilities import CODE_SUFFIXES, SHELL_SUFFIXES
from rigseal.collectors import common
from rigseal.collectors.gitignore import is_ignored
from rigseal.model import Item

SUFFIXES = SHELL_SUFFIXES | CODE_SUFFIXES
COMMAND_KEYS = {"command", "commandWindows", "command_windows", "bash", "powershell", "windows", "linux", "osx", "exec", "args", "headersHelper"}  # in hooks and helpers, over all agents
HELPERS = (
    "statusLine", "subagentStatusLine", "fileSuggestion", "apiKeyHelper", "awsAuthRefresh", "awsCredentialExport", "gcpAuthRefresh",
    "otelHeadersHelper", "notify", "extraKnownMarketplaces",
)  # fmt: skip
PROJECT_VARS = re.compile(
    r"\$\(git rev-parse --show-toplevel[^()]*\)|\$\{workspaceFolder\}|\$(PWD|(CLAUDE|GEMINI|CURSOR|DEVIN)_PROJECT_DIR)\b"
    r"|\$\{(PWD|(CLAUDE|GEMINI|CURSOR|DEVIN)_PROJECT_DIR)(:-[^{}]*)?\}"
)
# Any other variable, or command in $() or backticks, in front of a path.
OTHER_VARS = re.compile(r"(\$env:\w+|\$\w+|\$\{(?!(CLAUDE_PROJECT_DIR|HOME)\})[^{}]*(\{[^{}]*\}[^{}]*)*\}|\$\([^()]*\)|`[^`]*`)[\"']?(?=[/\\])")
HOME_VARS = re.compile(r"\$(\{)?HOME(?(1)\}|\b)|\$\{(env:HOME|userHome)\}")

LONGEST_PATH = 4096  # Linux opens nothing longer, and taking such a word apart as a path would take minutes
MOST_PLACES = 200_000  # words times folders, over all commands: far more than any real setup has, and still seconds

Start = tuple[Path, bool]  # a folder a command starts in, and whether its path is one only this machine has


def script_items(items: list[Item], home: Path, project: Path | None, errors: dict[str, str]) -> list[Item]:
    """An agent with a command too long to search is recorded in `errors`: what it would run is not known."""
    folders = {Path(i.path) for i in items if i.kind in ("skill", "plugin")}  # hashed whole already
    found: dict[tuple[str, str, str], Item] = {}
    looked: Counter[str] = Counter()
    for item in items:
        root = home if item.scope == "user" else project
        if root is None or item.agent in errors or item.scope not in ("user", "project", "local") or item.kind not in ("mcp", "settings"):
            continue
        # In your own config a project variable names another file in every project, so it stays as written.
        here = None if item.scope == "user" else project
        tops = [t for t in ((project, home) if item.scope == "local" else (root,)) if t]
        for parts, base in _commands(item, root, home, here):
            looked[item.agent] += 20 * len(parts)  # taking one apart costs about as much as twenty look-ups
            words = _words(parts) if looked[item.agent] <= MOST_PLACES else []
            looked[item.agent] += len(words)
            if looked[item.agent] > MOST_PLACES:
                errors[item.agent] = f"{item.path}: too many words in its commands to look for the scripts they run"
                break
            # A command can name the folder it starts in: `cd x && ./y.sh`, `uv --directory x run y.py`.
            bases = dict([base])
            for w in words:
                if d := _folder(w, base[0], tops, home, here):
                    bases[d] = bases.get(d, True) and _pinned(w, base[1])
            looked[item.agent] += len(words) * (len(bases) - 1)
            if looked[item.agent] > MOST_PLACES:
                errors[item.agent] = f"{item.path}: a command there names too many folders to look for its scripts in all of them"
                break
            # Which folder it really starts in is not known: a name found in two of them counts in both.
            for word, (start, pinned) in product(words, bases.items()):
                path, top = next(((p, t) for t in tops if (p := _script(word, start, t, home, here))), (None, root))
                if path is None or not folders.isdisjoint(path.parents):
                    continue
                if item.scope == "user" and path.name == "rigseal":  # the hook setup adds
                    continue
                if item.scope == "project" and is_ignored(path, root):  # build output
                    continue
                # A path only this machine has names nothing in a clone, a worktree or CI: that one is yours.
                scope = "local" if item.scope == "project" and _pinned(word, pinned) else item.scope
                name = ("~/" if top == home else "") + path.relative_to(top).as_posix()
                key = (item.agent, scope, name)
                if key not in found:
                    outside = item.scope == "project" and common.escapes(path, top)
                    make = common.link_item if outside else common.single_file
                    found[key] = make(item.agent, path, scope, "script", name)
    return list(found.values())


def _pinned(word: str, start: bool = False) -> bool:
    """Written from the top of the disk or from your home folder, or relative to a folder that is (`start`)."""
    if PROJECT_VARS.match(word):
        return False
    return start or Path(word).is_absolute() or word.startswith("~/") or HOME_VARS.match(word) is not None


def _commands(item: Item, root: Path, home: Path, project: Path | None) -> Iterator[tuple[list[str], Start]]:
    """The strings of every command in the item, and the folder they are relative to."""
    raw = item.raw if isinstance(item.raw, dict) else {}
    if item.kind == "mcp":
        commands = [(list(_strings({k: raw.get(k) for k in ("command", "args", "headersHelper")}, True)), _start(raw, (root, False), home, project))]
    else:
        base = (Path(item.path).parent if item.scope == "user" else root), False
        # Devin's own hook file is the hooks object itself.
        commands = [([c], start) for c, start in _hooks(raw if item.name == "hooks.v1.json" else raw.get("hooks"), base, home, project)]
        commands += [(list(_strings(raw.get(k), not isinstance(raw.get(k), dict))), base) for k in HELPERS]
        if isinstance(tools := raw.get("tools"), dict):  # Gemini CLI
            commands += [(list(_strings(tools.get(k), True)), base) for k in ("discoveryCommand", "callCommand")]
    yield from commands


def _words(parts: list[str]) -> list[str]:
    return list(dict.fromkeys(w for part in parts for w in (part, *_split(part)) if len(w) <= LONGEST_PATH))


def _start(entry: dict, base: Start, home: Path, project: Path | None) -> Start:
    """The folder a server or hook starts in."""
    cwd = entry.get("cwd", entry.get("working_directory"))
    return (base[0] / _expand(cwd, home, project), _pinned(cwd, base[1])) if isinstance(cwd, str) else base


def _hooks(value: object, base: Start, home: Path, project: Path | None) -> Iterator[tuple[str, Start]]:
    """The commands under COMMAND_KEYS, each with the folder it starts in, and the usual one: the hook can name a folder
    that is only on another machine."""
    if isinstance(value, dict):
        start = _start(value, base, home, project)
        starts = [base] if start[0] == base[0] else [start, base]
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
    command = OTHER_VARS.sub(".", re.sub(r"(?<=\})[\"'](?=[/\\])", "", command))  # "$X"/a.sh is one piece
    pieces = re.split(r"[\s\"'`;|&<>()=,]+", command)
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


def _inside(path: Path, top: Path) -> bool:
    """`path.is_relative_to(top)`, which takes a very deep path apart folder by folder, each time."""
    p, t = os.path.normcase(path), os.path.normcase(top)
    return p == t or p.startswith(t.rstrip(os.sep) + os.sep)


def _folder(word: str, base: Path, tops: list[Path], home: Path, project: Path | None) -> Path | None:
    try:
        path = Path(os.path.normpath(base / _expand(word, home, project)))
        return path if any(_inside(path, t) for t in tops) and path.is_dir() else None
    except (OSError, ValueError):
        return None


def _script(word: str, base: Path, top: Path, home: Path, project: Path | None) -> Path | None:
    """The script a word names, if it is one inside `top`. One nobody may read can't run either, so it counts as gone."""
    try:
        path = Path(os.path.normpath(base / _expand(word, home, project)))
        if common.elsewhere(path, top):
            return None
        if not path.is_file():
            return None
        if not _inside(path, top):
            path = path.resolve()  # the config may spell the folder through a link
            if not _inside(path, top):
                return None
        known, outside = path.suffix.lower() in SUFFIXES, common.escapes(path, top)
        if outside:  # a program linked from elsewhere, as in .venv/bin, has no such suffix
            return path if known and os.access(path, os.R_OK) else None
        with path.open("rb") as f:
            return path if known or f.read(2) == b"#!" else None
    except (OSError, ValueError):  # not a path at all
        return None
