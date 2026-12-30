"""What the commands and the hooks share: collect, load the locks, work out drift, answer a hook.

Kept free of typer and rich, so a hook (run before every MCP call) starts fast."""

from __future__ import annotations

import _thread
import hashlib
import json
import os
import re
import signal
import sys
import threading
import time
from collections.abc import Iterator
from contextlib import contextmanager, nullcontext
from dataclasses import dataclass, field
from pathlib import Path

from rigseal import hooks, signing
from rigseal import lock as lk
from rigseal.cache import Cache, cache_path
from rigseal.capabilities import enrich
from rigseal.collectors import AGENTS_OF, COLLECTORS
from rigseal.collectors.gitignore import is_ignored, is_sparse, tracked
from rigseal.collectors.scripts import script_items
from rigseal.model import CollectError, Item, hash_file, one_scan
from rigseal.readers import read_json
from rigseal.signing import SignError


class NotSetUp(CollectError):
    """No machine lock yet."""


def inventory(home: Path, project: Path | None, errors: dict[str, str] | None = None, files: bool = True) -> list[Item]:
    """Everything the agents load. With `errors`, an agent whose config can't be read is recorded there and skipped.
    Without `files`, only config files are read: enough for MCP servers, and nothing else in the result can be trusted."""
    items: list[Item] = []
    with one_scan(files):
        for collect in COLLECTORS:
            try:
                items += collect(home, project)
            except Exception as e:
                if errors is None:
                    raise
                errors.update(dict.fromkeys(AGENTS_OF[collect], str(e) or type(e).__name__))
        if files:
            for item in items:
                if item.scope == "project" and item.kind != "mcp" and project and _is_yours(item, project):
                    item.scope = "local"
            found: dict[str, str] = {}
            items += script_items(items, home, project, found)
            if found:
                if errors is None:
                    raise CollectError("; ".join(found.values()))
                errors.update(found)
                items = [i for i in items if i.agent not in found]
    if files:
        cache = Cache(cache_path(home))
        enrich(items, cache)
        cache.save()
    return items


def _is_yours(item: Item, project: Path) -> bool:
    """What git ignores is not the team's: a clone and CI don't have it, so it goes in the machine lock. MCP servers
    stay where their config is, since the gate has to find them without asking git."""
    path = Path(item.path)
    return is_ignored(path / "SKILL.md" if item.kind == "skill" and (path / "SKILL.md").is_file() else path, project)


def project_root(start: Path, home: Path) -> Path:
    """You or the agent may be in a subfolder; the project's lock and config live at its top. A folder approved here with
    a lock of its own stays a project when that lock is gone: a pull that deletes it must not hide what changed there."""
    start, home = start.resolve(), home.expanduser().resolve()
    approved: set[str] | None = None
    for folder in (start, *start.parents):
        if folder == home:
            break
        if (folder / lk.REPO_LOCK_NAME).exists() or (folder / ".git").exists():
            return folder
        if approved is None:
            try:
                machine = lk.read_lock(lk.machine_lock_path(home))
            except CollectError:  # whoever needs this lock next says what is wrong with it
                machine = None
            approved = set(machine.accepted) if machine else set()
        if approved and main_checkout(folder) in approved:
            return folder
    return start


def main_checkout(project: Path) -> str:
    """The folder that names this repo in the machine lock: a git worktree counts as the checkout it was made from, so
    a new worktree doesn't ask again. The checkout has to list the worktree itself, since a folder that arrived as an
    archive can hold a `.git` file that points anywhere."""
    top = next((f for f in (project, *project.parents) if (f / ".git").exists()), project)
    link = top / ".git"
    try:
        if link.is_file() and link.stat().st_size < 4096 and (text := link.read_text(encoding="utf-8")).startswith("gitdir:"):
            entry = (top / text.removeprefix("gitdir:").strip()).resolve()
            listed = Path((entry / "gitdir").read_text(encoding="utf-8").strip())
            if entry.parent.name == "worktrees" and entry.parents[1].name == ".git" and (entry / listed).resolve() == link.resolve():
                return str(entry.parents[2] / project.relative_to(top))
    except (OSError, ValueError):
        pass
    return str(project)


def current_folder() -> Path:
    try:
        return Path.cwd()
    except FileNotFoundError:
        raise CollectError("the folder you are in was deleted. Change to another one, or name the project with -p") from None


def resolve_paths(home: Path, project: Path | None) -> tuple[Path, Path | None]:
    """Resolve paths. Without --project, the project is the repo around the current folder, as it is for the hooks.
    The project is None when it is the home folder itself, so user config isn't counted twice."""
    home = home.expanduser().resolve()
    project = project_root(current_folder(), home) if project is None else project.resolve()
    return home, None if project == home else project


@dataclass
class Ctx:
    home: Path
    project: Path | None
    items: list[Item]
    current: lk.Current
    repo: lk.Lock | None
    machine: lk.Lock | None
    unreadable: dict[str, str] = field(default_factory=dict)  # agent -> why its config could not be read
    left_out: set[str] = field(default_factory=set)  # repo lock entries missing in a sparse checkout: gone or only not on this disk, so they stay as they are

    no_signers: str = ""  # why the repo's own signer list can't be used: nothing its lock says counts then

    @property
    def project_key(self) -> str:
        return str(self.project) if self.project else ""

    @property
    def repo_key(self) -> str:
        return main_checkout(self.project) if self.project else ""


def load_ctx(home: Path, project: Path | None, errors: dict[str, str] | None = None, files: bool = True) -> Ctx:
    home, proj = resolve_paths(home, project)
    items = inventory(home, proj, errors, files)
    repo = lk.read_lock(lk.repo_lock_path(proj), repo=True) if proj else None
    machine = lk.read_lock(lk.machine_lock_path(home))
    ctx = Ctx(home, proj, items, lk.split(items, home, proj or home), repo, machine, errors or {})
    if proj and repo:
        gone = {k: str(e.get("path", "")) for k, e in repo.items.items() if k not in ctx.current.repo and (files or k.split("/")[2:3] == ["mcp"])}  # the gate reads no others
        # From a file that is here, it was really removed. Of a script, the config that names it can be what is missing.
        absent = {k for k, path in gone.items() if k.split("/")[2:3] == ["script"] or not (proj / path).exists()}
        if absent and is_sparse(proj):
            ctx.left_out = absent
        if files and not (proj / SIGNERS).exists() and tracked(proj, SIGNERS):
            git, sparse = lk.git_in(proj), is_sparse(proj)
            back = f"In a sparse checkout: `{git} sparse-checkout add .rigseal`" if sparse else f"To get it back: `{git} restore {SIGNERS}`"
            ctx.no_signers = f"{SIGNERS} is in the repo but not on this disk, so who signed can't be checked. {back}. To give it up: `{git} rm {'--sparse ' if sparse else ''}{SIGNERS}`"
    return ctx


SIGNERS = ".rigseal/allowed_signers"  # the repo's own list


def reread_machine(ctx: Ctx) -> None:
    """Take the machine lock as it is on disk now: an approve in another project may have written it since `ctx` was loaded.
    A repo lock other than the one the person was shown stops here, and so does a machine lock that is no longer trusted."""
    repo = lk.read_lock(lk.repo_lock_path(ctx.project), repo=True) if ctx.project else None
    machine = lk.read_lock(lk.machine_lock_path(ctx.home))
    now = Ctx(ctx.home, ctx.project, ctx.items, ctx.current, repo, machine, no_signers=ctx.no_signers)
    distrust(now)
    trusted = ctx.machine and (ctx.machine.items or ctx.machine.projects or ctx.machine.accepted)
    for path, changed in ((lk.repo_lock_path(ctx.project) if ctx.project else None, now.repo != ctx.repo), (lk.machine_lock_path(ctx.home), trusted and now.machine != machine)):
        if changed:
            raise CollectError(f"{path} changed while you were looking at it. Nothing was approved: run it again")
    ctx.machine = now.machine or ctx.machine


MAX_SIG_BYTES = 64 * 1024  # an SSH signature is a few hundred bytes


def changes(ctx: Ctx, repo_only: bool) -> list[lk.Change]:
    """Drift against the locks. A missing repo lock counts as empty, so a fresh clone's MCP servers show as added."""
    paths = {lk.item_key(i): Path(i.path) for i in ctx.items}

    def diff(locked: dict[str, dict], current: dict[str, dict], name: str) -> list[lk.Change]:
        return lk.diff_entries(lk.from_0_2_0(locked, current, lambda key: hash_file(paths[key])), current, name)

    result = [c for c in diff(ctx.repo.items if ctx.repo else {}, ctx.current.repo, "repo") if c.key not in ctx.left_out]
    if not repo_only:
        if ctx.machine is None:
            raise NotSetUp(f"no machine lock at {lk.machine_lock_path(ctx.home)}. Run `rigseal setup` first. `check` and `diff` can look at this repo's lock alone with --repo.")
        result += diff(ctx.machine.items, ctx.current.machine, "machine")
        local = diff(ctx.machine.projects.get(ctx.project_key, {}), ctx.current.local, "machine")
        known = ctx.machine.accepted.get(ctx.repo_key, {})  # accepted before, say on another branch or in another worktree
        result += [c for c in local if c.status == "outdated" or c.key not in ctx.current.local or lk.unaccepted(known, {c.key: ctx.current.local[c.key]})]
        result = _with_unaccepted(ctx, result)
    return [c for c in result if c.key.split("/", 1)[0] not in ctx.unreadable]  # those items only look removed


def _with_unaccepted(ctx: Ctx, found: list[lk.Change]) -> list[lk.Change]:
    """A repo lock arrives with a clone or a pull, so what it approves counts here only once a person accepted it on
    this machine. A signature doesn't replace that: it says who signed, not for which repo or when.
    An item changed here on top of an entry not accepted here is shown against the state that was, or the edit would hide
    the rest. If none ever was, it stays as it differs from the lock, and says that the lock's entry is new here too."""
    changed = {c.key for c in found if c.status != "outdated"}
    known = ctx.machine.accepted.get(ctx.repo_key, {}) if ctx.machine else {}
    foreign = {c.key for c in lk.unaccepted(known, {k: e for k, e in ctx.repo.items.items() if k in changed})} if ctx.repo else set()
    for c in found:
        c.lock_unaccepted = c.key in foreign and c.key not in known
    in_lock = {k: e for k, e in ctx.current.repo.items() if k not in changed or (k in foreign and k in known)}
    new = lk.unaccepted(known, in_lock) if ctx.machine else []
    keys = {c.key for c in new}
    return [c for c in found if c.key not in keys] + new


def drift(ctx: Ctx) -> tuple[list[lk.Change], str | None]:
    """All drift, for hooks and watch. Without a machine lock rigseal is not set up: nothing is checked, a note says so.
    Entries whose bytes are as approved and only their recorded details are outdated are left to `check` and `diff`."""
    if ctx.machine is None:
        return [], f"rigseal is not set up (no {lk.machine_lock_path(ctx.home)}); run `rigseal setup`."
    problems = distrust(ctx)
    found = [c for c in changes(ctx, repo_only=False) if c.status != "outdated"]
    return found, "; ".join(problems) or None


def distrust(ctx: Ctx, allowed: Path | None = None, require: bool = False) -> list[str]:
    """A lock that fails its signature approves nothing: empty it here, so everything it listed shows as a change.
    With `require`, so does one signed by somebody no outside list knows; one nobody signed is only reported as unsigned.
    Returns what was wrong. The emptied lock still says it was signed, so approving can't quietly drop signing."""
    problems = []
    for name in ("repo", "machine"):
        lock = getattr(ctx, name)
        if lock and (bad := lock_problems(ctx, lock, require and bool(lock.signed_by), allowed)):
            problems += bad
            setattr(ctx, name, lk.Lock(lock.path, signed_by=lock.signed_by))
    return problems


def item_paths(ctx: Ctx) -> dict[str, str]:
    """Key -> absolute path, for current items and for locked ones that are gone."""
    out = {}
    locked = [(ctx.repo.items if ctx.repo else {}, ctx.project or ctx.home)]
    if ctx.machine:
        locked += [(ctx.machine.items, ctx.home), *((v, ctx.home) for v in ctx.machine.projects.values())]
    for entries, base in locked:
        for key, e in entries.items():
            path = str(e.get("path", ""))
            out[key] = str(ctx.home / path[2:] if path.startswith("~/") else base / path)
    out.update({lk.item_key(i): i.path for i in ctx.items})
    return out


def lock_problems(ctx: Ctx, lock: lk.Lock, require: bool, allowed: Path | None = None) -> list[str]:
    """Signature problems of one lock. A repo lock is checked against the repo's own signer list, and against the one
    you name. Not being in ~/.rigseal/allowed_signers is no problem: such a lock just isn't accepted on this machine until
    you approve it (`_with_unaccepted`). With `require` there is no such step, and the repo can edit its own list along
    with the lock, so a list from outside the repo has to pass too."""
    machine_list = lk.rigseal_dir(ctx.home) / "allowed_signers"
    project = ctx.project if ctx.project and lock.path == lk.repo_lock_path(ctx.project) else None
    if project and ctx.no_signers:
        return [ctx.no_signers]
    own = project / SIGNERS if project else machine_list
    named = allowed or (Path(v).expanduser() if (v := os.environ.get("RIGSEAL_ALLOWED_SIGNERS")) else None)
    outside = (named or (machine_list if require and machine_list.is_file() else None)) if project else None
    signers = own if project and not require else signing.allowed_signers_for(own, ctx.project)

    sig = lock.sig_path
    if sig.is_symlink() or (sig.exists() and (not sig.is_file() or sig.stat().st_size > MAX_SIG_BYTES)):
        return [f"{sig} is not a signature file"]
    if sig.exists() and b"<<<<<<< " in sig.read_bytes():
        return [f"{sig} has merge conflicts. Merge the config files first, then take one whole side of the lock: `{lk.git_in(lock.path.parent)} checkout HEAD -- {lock.path.name} {sig.name}`, run `rigseal approve`, and commit both"]
    if not sig.exists():
        if lock.signed_by:
            return [f"{lock.path} says it is signed by {lock.signed_by} but {lock.sig_path.name} is missing. Commit it too, or run `rigseal approve` with a signing key"]
        needed = signers.is_file() or named if project else machine_list.is_file()  # git's own list is there for commits
        if require or needed:  # once signers are set up, unsigned is not ok
            fix = ". Someone whose key is in the signer list has to run `rigseal approve --key <their SSH key>` and commit the lock and its .sig" if project else "" if not machine_list.is_file() else f". {machine_list} exists, so it has to be: run `rigseal approve --key <your SSH key>`, or delete {machine_list} to stop signing"
            return [f"{lock.path} is not signed{fix}"]
        return []
    if not lock.signed_by:
        return [f"{lock.path} has a signature but no signedBy"]
    lists = ([signers] if signers.is_file() or (outside is None and (require or not project)) else []) + ([outside] if outside else [])
    try:
        if not lists:  # nobody to compare the signer with, but the lock must still be the one that was signed
            signing.intact(lock.path)
        for signer_list in dict.fromkeys(lists):
            signing.verify(lock.path, lock.signed_by, signer_list)
    except SignError as e:
        return [str(e) if lock.path.name in str(e) else f"{lock.path}: {e}"]
    if require and project and outside is None and signers.is_relative_to(project):
        return [f"{lock.path} is only checked against a signer list inside the repo, which anyone who can edit the lock can change. Pass --allowed-signers."]
    return []


def signature_problems(ctx: Ctx, repo_only: bool, require: bool, allowed: Path | None = None) -> list[str]:
    problems = []
    if ctx.repo and ctx.project:
        problems += lock_problems(ctx, ctx.repo, require, allowed)
    if ctx.machine and not repo_only:
        problems += lock_problems(ctx, ctx.machine, require)
    return problems


AGENTS = ("claude-code", "cursor", "codex", "gemini-cli", "copilot")
GATE_EVENTS = ("PreToolUse", "beforeMCPExecution", "BeforeTool")  # run before every MCP call: these read config files only


def _session_folders(agent: str, payload: dict) -> list[Path]:
    """The folders the agent's session belongs to. Claude Code's `cwd` follows every `cd`, so the project folder it
    gives its hooks comes first. Cursor and Codex send their workspace folders: each one can bring servers."""
    roots = payload.get("workspace_roots")
    roots = [r for r in roots if isinstance(r, str) and r] if isinstance(roots, list) else []
    if roots and agent in ("cursor", "codex"):
        return [Path(_drive_path(r)) for r in dict.fromkeys(roots)]
    first = os.environ.get("CLAUDE_PROJECT_DIR") if agent == "claude-code" else payload.get("workspace_cwd")
    for value in (first, payload.get("cwd"), *roots):
        if isinstance(value, str) and value:
            return [Path(value)]
    return [Path.cwd()]


def _drive_path(path: str) -> str:
    """Editors built on VS Code write a Windows folder as `/c:/work`."""
    return path[1:] if sys.platform == "win32" and re.match(r"/[A-Za-z]:", path) else path


def _account_home() -> Path:
    """The account's own home folder, not $HOME, which a repo's settings can set for hooks."""
    try:
        import pwd

        return Path(pwd.getpwuid(os.getuid()).pw_dir).resolve()
    except (ImportError, KeyError):
        return Path.home().resolve()


def planted_lock_dir(home: Path, where: Path) -> str | None:
    """Why the machine lock folder can't be trusted, if it can't. $RIGSEAL_DIR and $HOME move it, and a repo's settings
    can set env for hooks: relative, or inside the project, it is a lock the repo writes itself, so nothing it
    approves counts. Checked before any lock is read."""
    raw = os.environ.get("RIGSEAL_DIR")
    if raw and not Path(raw).is_absolute():
        return "RIGSEAL_DIR is a relative path, so the repo decides which lock is used"
    if not raw and not Path(str(home)).is_absolute():
        return "HOME is a relative path, so the repo decides which lock is used"
    lock_dir = lk.rigseal_dir(home.expanduser()).resolve()
    start = where.resolve()
    top = next((f for f in (start, *start.parents) if (f / lk.REPO_LOCK_NAME).exists() or (f / ".git").exists()), start)
    if top != _account_home() and lock_dir.is_relative_to(top):
        which = "RIGSEAL_DIR" if raw else "HOME"
        return f"{which} puts the machine lock folder {lock_dir} inside this project, so the repo can write its own lock"
    return None


def unknown_servers(home: Path) -> tuple[bool, list[str]]:
    """(deny MCP servers rigseal knows nothing of, the names that are fine), from the user's settings.json.
    What can't be understood is an error, so the gate stays shut: a typo must not turn the setting off."""
    path = lk.settings_path(home)
    if (settings := read_json(path)) is None:
        return False, []
    value = settings.get("unknown_servers")
    listed = isinstance(value, list) and all(isinstance(n, str) and n.strip() for n in value)
    if settings.keys() != {"unknown_servers"} or not (listed or value in ("warn", "deny")):
        raise CollectError(f'{path} can only hold "unknown_servers": "warn", "deny" or a list of server names')
    return value != "warn", value if isinstance(value, list) else []


def _first_today(home: Path, agent: str, name: str) -> bool:
    """Whether this warning wasn't given in the last 24 hours. An empty file in the cache folder remembers it."""
    mark = cache_path(home).parent / "warned" / hashlib.sha256(f"{agent}/{name}".encode("utf-8", "replace")).hexdigest()[:32]
    try:
        if abs(time.time() - mark.stat().st_mtime) < 24 * 3600:
            return False
    except OSError:
        pass
    try:
        mark.parent.mkdir(parents=True, exist_ok=True)
        mark.touch()
    except OSError:
        pass  # then it is given again
    return True


GATE_SECONDS = 20  # the hooks are installed with 30, and some agents let the call through once that has passed


@contextmanager
def _within(seconds: float) -> Iterator[None]:
    """Stop what runs inside after so many seconds, with an exception that no `except Exception` on the way swallows."""

    def stop(*_: object) -> None:
        raise KeyboardInterrupt(f"the check took too long (over {seconds} seconds), so it was stopped")

    def interrupt() -> None:
        if sys.platform == "win32":
            _thread.interrupt_main()
        else:
            signal.pthread_kill(main, signal.SIGINT)  # also wakes it from waiting for git or a slow disk

    main, before = threading.get_ident(), signal.signal(signal.SIGINT, stop)
    timer = threading.Timer(seconds, interrupt)
    timer.daemon = True
    timer.start()
    try:
        yield
    finally:
        timer.cancel()
        timer.join()
        signal.signal(signal.SIGINT, before)


def run_hook(agent: str, home: Path, raw: bytes) -> tuple[str | None, str | None, int]:
    """Answer one agent hook from its raw stdin. Returns (stdout, stderr, exit code). Never raises: a failed check
    must not open the gate."""
    try:
        payload = json.loads(raw or b"{}")  # empty: a person ran it by hand
        if not isinstance(payload, dict):
            raise ValueError
    except (ValueError, RecursionError):  # also bytes that aren't text. Nothing can be checked; exit code 2 blocks
        return None, "rigseal: could not read the hook input, so nothing was checked.", 2
    if agent == "copilot" and payload.get("hook_event_name") == "PreToolUse" and not hooks.copilot_mcp_tool(payload):
        return None, None, 0  # VS Code runs the hook before every tool, not only MCP calls
    errors: dict[str, str] = {}
    gate = payload.get("hook_event_name") in GATE_EVENTS
    planted = None
    try:
        folders = _session_folders(agent, payload)
        if planted := next((p for f in folders if (p := planted_lock_dir(home, f))), None):
            raise CollectError(planted)  # don't read a lock the repo may have written: it can be huge or hostile
        found, paths, notes, no_lock = [], {}, [], False
        live: set[str] = set()
        strict, listed = False, []
        with _within(GATE_SECONDS) if gate else nullcontext():
            if gate:
                strict, listed = unknown_servers(home.expanduser())
            for top in dict.fromkeys(project_root(f, home) if f.is_dir() else home for f in folders):
                ctx = load_ctx(home, top, errors, files=not gate)
                no_lock = no_lock or ctx.machine is None  # the lock this check read, not one written since
                here, problem = drift(ctx)
                known = {f.key for f in found}
                found += [c for c in here if c.key not in known]
                paths |= {k: v for k, v in item_paths(ctx).items() if k not in paths}
                live |= {lk.item_key(i) for i in ctx.items}
                notes.append(problem)
        note = "; ".join(dict.fromkeys(filter(None, notes))) or None
        if gate:  # no file was hashed, so only what the configs say about MCP servers means anything
            found = [c for c in found if c.key.split("/", 3)[2:3] == ["mcp"]]
        if errors:
            note = " ".join(filter(None, [note, f"rigseal could not read the config of: {', '.join(sorted(errors))}."]))
        broken = next((errors[a] for a in hooks.LOADS.get(agent, (agent,)) if a in errors), None)
    except (Exception, KeyboardInterrupt) as e:  # noqa: BLE001  never crash the agent, and never let a failed check open the MCP gate
        found, note, paths, broken = [], f"rigseal could not check the agent setup: {e}", {}, str(e) or type(e).__name__
        no_lock, strict, listed, live = False, False, [], set()  # broken already denies
    err = None
    try:
        if no_lock:
            # The hook is installed, so the lock was deleted or setup never finished. Deleting a file must not open the gate.
            where_lock = lk.machine_lock_path(home.expanduser().resolve())
            broken = f"there is no machine lock at {where_lock}. Run `rigseal setup`, or `rigseal setup --remove` to turn rigseal off" if gate else None
        if agent == "claude-code":
            reply, code = hooks.claude_code(payload, found, paths, note, broken)
        elif agent == "codex":
            reply, code = hooks.codex(payload, found, paths, note, broken)
        elif agent == "copilot":
            reply, err, code = hooks.copilot(payload, found, note, broken)
        elif agent == "gemini-cli":
            reply, code = hooks.gemini(payload, found, note, broken)
        else:
            reply, code = hooks.cursor(payload, found, note, broken)
        passes = gate and not broken and code == 0 and (reply is None or reply.get("permission") == "allow")
        if passes and (name := hooks.unknown_server(agent, payload, live, listed, strict)):
            text = hooks.unknown_text(agent, name, lk.settings_path(home), strict)
            if strict:
                reply, err, code = hooks.deny(agent, text)
            elif _first_today(home, agent, name.split("-")[0] if agent == "copilot" else name):
                reply = hooks.warn(agent, f"{text} {hooks.show(note, 600)}" if note else text)
        return (json.dumps(reply) if reply is not None else None), err, code
    except Exception as e:  # noqa: BLE001  a reply that can't be built must not read as "allow"
        return None, f"rigseal: could not answer the hook: {hooks.show(e, 300)}", 2
