"""Add rigseal's hooks to the user's agent config. It appends its own hooks and brings its own older entries up to
date; every other setting and hook is kept as it is."""

from __future__ import annotations

import contextlib
import json
import os
import re
import shlex
import shutil
import sys
from dataclasses import dataclass
from pathlib import Path

from rigseal.collectors.claude_code import claude_dir
from rigseal.collectors.gemini import gemini_dir
from rigseal.collectors.vscode import copilot_dir, vscode_user_dir
from rigseal.model import CollectError
from rigseal.readers import read_json, read_toml

CLAUDE_COMMAND = "rigseal hook claude-code"
CURSOR_COMMAND = "rigseal hook cursor"
CODEX_COMMAND = "rigseal hook codex"
GEMINI_COMMAND = "rigseal hook gemini-cli"
COPILOT_COMMAND = "rigseal hook copilot"


# Every MCP call, and the agent's own tools that read a server's resources (ReadMcpResourceTool, read_mcp_resource) or load its skills.
CLAUDE_MATCHER = "mcp__.*|.*McpResource.*|^Skill$"
CODEX_MATCHER = "mcp__.*|.*mcp_resource.*"
OLD_MATCHER = "mcp__.*"  # what rigseal 0.2.0 installed for both


def _claude(matcher: str, command: str = CLAUDE_COMMAND, **more: object) -> dict:
    return {"matcher": matcher, "hooks": [{"type": "command", "command": command, "timeout": 30, **more}]}


@dataclass
class Target:
    agent: str
    path: Path
    command: str
    wanted: dict[str, dict]  # event -> the entry to add
    base: dict  # what a new file starts with
    probes: dict[str, tuple[str, ...]] | None = None  # event -> values its matcher must fire for; None: no matchers


SYSTEM_FOLDERS = ("/bin", "/usr/bin", "/usr/local/bin")


def _full(command: str) -> str:
    """The command with the full path to rigseal, when it lives where only your shell looks. An app started from the
    macOS Dock doesn't have ~/.local/bin in its PATH: a bare name would fail there, and a failed hook denies every call."""
    program = shutil.which("rigseal")
    if sys.platform == "win32" or not program or not os.path.isabs(program) or str(Path(program).parent) in SYSTEM_FOLDERS:
        return command
    return shlex.quote(program) + command.removeprefix("rigseal")


def throwaway(program: str | None) -> bool:
    """In a cache, which tools mark with CACHEDIR.TAG. uv marks each venv too, so only the folders above that one count."""
    return bool(program) and any((folder / "CACHEDIR.TAG").exists() for folder in Path(program).parents[2:])


def targets(home: Path) -> list[Target]:
    """One target per agent that is installed, which means its folder exists."""
    found = _targets(home)
    for t in found:
        for entry in t.wanted.values():
            for hook in entry.get("hooks", [entry]):
                hook["command"] = _full(t.command)
    return found


def _targets(home: Path) -> list[Target]:
    found = []
    if (claude := claude_dir(home)).is_dir():
        wanted = {
            "SessionStart": _claude("startup|resume"),
            # Without onFailure a hook that crashes, times out or can't start lets the call through (Claude Code 2.1.295+).
            "PreToolUse": _claude(CLAUDE_MATCHER, onFailure="block"),
            "ConfigChange": _claude("user_settings|project_settings|local_settings|skills"),
        }
        probes = {"SessionStart": ("startup", "resume"), "PreToolUse": MCP_CALLS, "ConfigChange": CONFIG_SOURCES}
        found.append(Target("claude-code", claude / "settings.json", CLAUDE_COMMAND, wanted, {}, probes))
    codex_home = Path(os.environ["CODEX_HOME"]) if os.environ.get("CODEX_HOME") else home / ".codex"
    if codex_home.is_dir():
        # Same shape as Claude Code's, onFailure included.
        wanted = {
            "SessionStart": _claude("startup|resume", CODEX_COMMAND),
            "PreToolUse": _claude(CODEX_MATCHER, CODEX_COMMAND, onFailure="block"),
        }
        probes = {"SessionStart": ("startup", "resume"), "PreToolUse": CODEX_MCP_CALLS}
        found.append(Target("codex", codex_home / "hooks.json", CODEX_COMMAND, wanted, {}, probes))
    if (gemini := gemini_dir(home)).is_dir():
        run = {"type": "command", "command": GEMINI_COMMAND, "timeout": 30_000}  # milliseconds here
        # The matcher is a regex that can match anywhere, so this covers `read_mcp_resource` as well.
        wanted = {"SessionStart": {"hooks": [run]}, "BeforeTool": {"matcher": "mcp_", "hooks": [run]}}
        probes = {"SessionStart": ("startup", "resume"), "BeforeTool": GEMINI_MCP_CALLS}
        found.append(Target("gemini-cli", gemini / "settings.json", GEMINI_COMMAND, wanted, {}, probes))
    if (copilot := copilot_dir(home)).is_dir() or vscode_user_dir(home).is_dir():
        # A file of its own: every hooks/*.json is read, by the Copilot CLI and by VS Code. The matcher keeps Copilot from
        # running it before built-in tools, where a missing rigseal would deny them all. VS Code's older agent ignores it.
        run = {"type": "command", "command": COPILOT_COMMAND, "timeoutSec": 30}
        wanted = {"SessionStart": dict(run), "PreToolUse": {**run, "matcher": ".*[-/].*|mcp_.*"}}
        found.append(Target("copilot", copilot / "hooks" / "rigseal.json", COPILOT_COMMAND, wanted, {"version": 1}))
    if (home / ".cursor").is_dir():
        wanted = {"sessionStart": {"command": CURSOR_COMMAND}, "beforeMCPExecution": {"command": CURSOR_COMMAND, "failClosed": True}}
        found.append(Target("cursor", home / ".cursor" / "hooks.json", CURSOR_COMMAND, wanted, {"version": 1}))
    return found


def _read(target: Target, write: bool = False) -> dict:
    doc = read_json(target.path)
    if doc is None:
        return dict(target.base)
    try:
        if not write:
            return _checked(target, doc)
        json.loads(target.path.read_text(encoding="utf-8-sig").strip() or "{}")
    except ValueError as e:  # read_json accepts comments, but writing the file back would lose them
        raise CollectError(
            f"{target.path} has comments or trailing commas, so rigseal won't rewrite it. Add the hooks by hand (see docs/reference.md)."
        ) from e
    return _checked(target, doc)


def _checked(target: Target, doc: dict) -> dict:
    hooks = doc.get("hooks", {})
    if not isinstance(hooks, dict) or not all(isinstance(v, list) for v in hooks.values()):
        raise CollectError(f"{target.path}: `hooks` is not in the expected format, so rigseal won't rewrite it.")
    return doc


UP_TO_USER = ("command", "timeout", "timeoutSec")  # a full path to rigseal or a longer timeout is the user's choice


EXACT_MATCHER = re.compile(r"^[A-Za-z0-9_\- ,|]*$")
MCP_CALLS = ("mcp__*", "*McpResource*", "Skill")  # every MCP call: no sample can prove that, so only a matcher known to match all counts
CODEX_MCP_CALLS = ("mcp__*", "*mcp_resource*")
GEMINI_MCP_CALLS = ("mcp_*",)
ALL_MCP_MATCHERS = {MCP_CALLS: (None, "", "*", ".*", CLAUDE_MATCHER), CODEX_MCP_CALLS: (None, "", "*", ".*", CODEX_MATCHER), GEMINI_MCP_CALLS: (None, "", "*", ".*", "mcp_")}
CONFIG_SOURCES = ("user_settings", "project_settings", "local_settings", "skills")


def fires(matcher: object, value: str) -> bool:
    """Whether a Claude Code matcher runs the hook for `value`. Empty, missing or `*` match all; letters, digits,
    `_`, `-`, spaces, `,` and `|` are an exact name or a list of names; anything else is an unanchored regex."""
    if matcher is None or matcher in ("", "*"):
        return True
    if not isinstance(matcher, str):
        return False
    if EXACT_MATCHER.match(matcher):
        return value in {m.strip() for m in re.split(r"[|,]", matcher)}
    try:
        return re.search(matcher, value) is not None
    except re.error:
        return False


def covers(matcher: object, probes: tuple[str, ...]) -> bool:
    if probes in ALL_MCP_MATCHERS:
        return matcher in ALL_MCP_MATCHERS[probes]
    return all(fires(matcher, p) for p in probes)


def _runs(h: object, command: str) -> bool:
    """True if a hook runs `rigseal hook <agent>`, by name or by a path to rigseal, not some other program ending so."""
    if not isinstance(h, dict) or not isinstance(cmd := h.get("command"), str):
        return False
    if cmd == command or cmd.endswith((" " + command, "/" + command, "\\" + command)):
        return True
    try:
        words = shlex.split(cmd)  # a quoted path with spaces
    except ValueError:
        return False
    return len(words) == 3 and Path(words[0]).name == "rigseal" and words[1:] == command.split()[1:]


def _gone(hook: dict) -> bool:
    """The hook calls rigseal by a full path where it no longer is, so it fails and every MCP call is denied."""
    try:
        program = Path(shlex.split(hook["command"], posix=sys.platform != "win32")[0].strip('"'))
    except ValueError:
        return False
    return program.is_absolute() and not program.exists()


def _ours(entries: list, command: str, probes: tuple[str, ...] | None = None) -> dict | None:
    """The hook in an event's list that runs rigseal. Claude Code nests hooks under `hooks`, Cursor lists them flat.
    With `probes`, only a hook whose group's matcher covers them counts: one under `Bash` never sees an MCP call."""
    for e in entries:
        if isinstance(e, dict):
            nested = e.get("hooks")
            if probes is not None and isinstance(nested, list) and not covers(e.get("matcher"), probes):
                continue
            for h in nested if isinstance(nested, list) else [e]:
                if _runs(h, command):
                    return h
    return None


def _probe(target: Target, event: str) -> tuple[str, ...] | None:
    return target.probes.get(event) if target.probes else None


def _settings(target: Target, event: str) -> dict:
    """What rigseal's hook for `event` must say besides its command, such as failing closed."""
    entry = target.wanted[event]
    hook = entry["hooks"][0] if "hooks" in entry else entry
    return {k: v for k, v in hook.items() if k not in UP_TO_USER}


def missing(target: Target) -> list[str]:
    """Events that don't call rigseal yet, or call it with older settings than it now needs.
    Raises CollectError if the file can't be read."""
    hooks = _read(target).get("hooks", {})
    out = []
    for event in target.wanted:
        mine = _ours(hooks.get(event, []), target.command, _probe(target, event))
        if mine is None or _gone(mine) or any(mine.get(k) != v for k, v in _settings(target, event).items()):
            out.append(event)
    return out


def refuses(target: Target) -> str | None:
    """Why `add` would refuse this file, if it would."""
    try:
        _read(target, write=True)
    except CollectError as e:
        return str(e)
    return None


def installed(target: Target) -> bool:
    """True if any event already calls rigseal, so what `missing` reports is an update, not a first install."""
    hooks = _read(target).get("hooks", {})
    return any(_ours(hooks.get(event, []), target.command) for event in target.wanted)


def turned_off(target: Target) -> str | None:
    """The setting that stops this agent from running hooks at all, if the user has it on."""
    if target.agent == "codex":
        config = read_toml(target.path.with_name("config.toml")) or {}
        if isinstance(features := config.get("features"), dict) and features.get("hooks") is False:
            return "features.hooks"
        state = config["hooks"].get("state") if isinstance(config.get("hooks"), dict) else None
        state = state if isinstance(state, dict) else {}
        groups = _read(target).get("hooks", {}).get("PreToolUse")
        for g, group in enumerate(groups if state and isinstance(groups, list) else []):
            own = group.get("hooks") if isinstance(group, dict) else None
            for i, hook in enumerate(own if isinstance(own, list) else []):
                entry = state.get(f"{target.path}:pre_tool_use:{g}:{i}")
                if _runs(hook, target.command) and isinstance(entry, dict) and entry.get("enabled") is False:
                    return "/hooks"
        return None
    if target.agent == "copilot":
        settings = read_json(target.path.parents[1] / "settings.json") or {}
        return "disableAllHooks" if settings.get("disableAllHooks") is True else None
    return hooks_off(target.agent, read_json(target.path) or {}, target.command)


def hooks_off(agent: str, settings: dict, command: str) -> str | None:
    if agent == "claude-code" and settings.get("disableAllHooks") is True:
        return "disableAllHooks"
    config = settings.get("hooksConfig")
    if agent == "gemini-cli" and isinstance(config, dict):
        if config.get("enabled") is False:
            return "hooksConfig.enabled"
        if isinstance(config.get("disabled"), list) and any(_runs({"command": c}, command) for c in config["disabled"]):
            return "hooksConfig.disabled"
    return None


def _widen(groups: list, target: Target, event: str) -> None:
    """The hook 0.2.0 installed gets today's matcher, rather than a second one beside it. Others in its group stay as they are."""
    for group in list(groups):
        own = group.get("hooks") if isinstance(group, dict) and group.get("matcher") == OLD_MATCHER else None
        if not isinstance(own, list):
            continue
        for hook in [h for h in own if _runs(h, target.command)]:
            matcher = target.wanted[event]["matcher"]
            if len(own) == 1:
                group["matcher"] = matcher
            else:
                own.remove(hook)
                groups.append({"matcher": matcher, "hooks": [hook]})


def add(target: Target) -> None:
    doc = _read(target, write=True)
    hooks = doc.setdefault("hooks", {})
    for event in missing(target):
        _widen(hooks.get(event, []), target, event)
        mine = _ours(hooks.get(event, []), target.command, _probe(target, event))
        if mine is None:
            hooks.setdefault(event, []).append(target.wanted[event])
        else:
            mine.update(_settings(target, event))
            if _gone(mine):
                mine["command"] = _full(target.command)
    _write(target.path, doc)


def remove(target: Target) -> bool:
    """Take rigseal's hooks out of the file, under any matcher. Other hooks stay. True if anything changed."""
    if not target.path.exists():
        return False
    doc = _read(target, write=True)
    hooks = doc.get("hooks", {})
    changed = False
    for event, entries in list(hooks.items()):
        kept = []
        for e in entries:
            nested = e.get("hooks") if isinstance(e, dict) else None
            if isinstance(nested, list):
                rest = [h for h in nested if not _runs(h, target.command)]
                if len(rest) < len(nested):
                    changed = True
                    if not rest:
                        continue
                    e = {**e, "hooks": rest}
            elif _runs(e, target.command):
                changed = True
                continue
            kept.append(e)
        if kept:
            hooks[event] = kept
        else:
            del hooks[event]
    if changed and not hooks and target.agent == "copilot":  # rigseal's own file
        try:
            target.path.unlink()
        except OSError as e:
            raise CollectError(f"cannot remove {target.path}: {e}") from e
    elif changed:
        _write(target.path, doc)
    return changed


def _write(path: Path, doc: dict) -> None:
    path = path.resolve()  # a symlink into a dotfiles repo stays a symlink
    tmp = path.with_name(path.name + ".rigseal-tmp")
    try:
        path.parent.mkdir(parents=True, exist_ok=True)
        tmp.write_text(json.dumps(doc, indent=2, ensure_ascii=False) + "\n", encoding="utf-8")
        if path.exists():
            shutil.copymode(path, tmp)
        tmp.replace(path)
    except (OSError, UnicodeEncodeError) as e:  # half an emoji is valid JSON, but not text
        raise CollectError(f"cannot write {path}: {e}") from e
    finally:
        with contextlib.suppress(OSError):
            tmp.unlink(missing_ok=True)
