from __future__ import annotations

import json
import os
import shutil
import sys
import time
from collections import Counter
from collections.abc import Set
from datetime import datetime
from pathlib import Path
from typing import Annotated, Any

import typer
from rich.console import Console
from rich.markup import escape
from rich.table import Table

from rigseal import __version__
from rigseal import lock as lk
from rigseal import hook_config, rules, sarif, signing
from rigseal import watch as wt
from rigseal.core import (
    SIGNERS,
    AGENTS,
    Ctx,
    NotSetUp,
    current_folder,
    distrust,
    drift,
    inventory,
    load_ctx,
    lock_problems,
    planted_lock_dir,
    reread_machine, resolve_paths,
    run_hook,
    signature_problems,
)
from rigseal.core import changes as _changes
from rigseal.hooks import STATUS
from rigseal.model import CollectError, Finding, Item
from rigseal.signing import SignError

app = typer.Typer(no_args_is_help=True, add_completion=False)
# soft_wrap: the terminal wraps long lines, so a path is never cut in two by a line break we added.
# highlight: Rich's colouring of numbers and paths takes minutes on a very long name.
out = Console(soft_wrap=True, highlight=False)
err = Console(stderr=True, soft_wrap=True, highlight=False)

ProjectOpt = Annotated[
    Path | None,
    typer.Option("--project", "-p", help="Project folder to inspect (default: the repo you are in).", exists=True, file_okay=False),
]
HomeOpt = Annotated[Path, typer.Option(hidden=True)]
JsonOpt = Annotated[bool, typer.Option("--json", help="Print JSON.")]
SarifOpt = Annotated[bool, typer.Option("--sarif", help="Print SARIF 2.1.0 (for GitHub code scanning).")]
RepoOpt = Annotated[bool, typer.Option("--repo", help="Only the repo lock (for CI).")]
KeyOpt = Annotated[Path | None, typer.Option("--key", help="SSH key to sign with (default: $RIGSEAL_SIGNING_KEY, then git user.signingkey).")]
NoSignOpt = Annotated[bool, typer.Option("--no-sign", help="Do not sign.")]
AllowUnsignedOpt = Annotated[bool, typer.Option("--allow-unsigned", help="Allow replacing a signed lock with an unsigned one.")]
AllowedSignersOpt = Annotated[
    Path | None,
    typer.Option("--allowed-signers", help="Signer list from outside the repo that must also accept the repo lock (default: $RIGSEAL_ALLOWED_SIGNERS, then ~/.rigseal/allowed_signers)."),
]


def _version(value: bool) -> None:
    if value:
        out.print(__version__, highlight=False)
        raise typer.Exit()


@app.callback()
def main(
    version: Annotated[
        bool | None,
        typer.Option("--version", help="Print the version and exit.", callback=_version, is_eager=True),
    ] = None,
) -> None:
    """A lockfile for your AI agent setup."""


def safe(text: object) -> str:
    """For printing anything that comes from a config or repo: it can't act as Rich markup, break the terminal
    encoding, or drive the terminal. Control and invisible characters (escape codes, newlines, bidi marks) show as escapes."""
    plain = str(text).encode("utf-8", "backslashreplace").decode()
    return escape("".join(ch if ch.isprintable() else ch.encode("unicode_escape").decode() for ch in plain))


def _fail(message: str) -> typer.Exit:
    err.print(f"[red]error:[/red] {safe(message)}")
    return typer.Exit(2)


def changes(ctx: Ctx, repo_only: bool) -> list[lk.Change]:
    try:
        return _changes(ctx, repo_only)
    except NotSetUp as e:
        raise _fail(str(e)) from e


def _paths(home: Path, project: Path | None) -> tuple[Path, Path | None]:
    try:
        return resolve_paths(home, project)
    except CollectError as e:
        raise _fail(str(e)) from e


def load(home: Path, project: Path | None) -> Ctx:
    """An agent whose config can't be read is named and left out: it must not keep you from the others."""
    errors: dict[str, str] = {}
    try:
        ctx = load_ctx(home, project, errors)
    except CollectError as e:
        raise _fail(str(e)) from e
    _say_unreadable(errors)
    if ctx.project and any(i.kind == "skill" and i.scope == "project" for i in ctx.items) and shutil.which("git") is None:
        err.print("[yellow]warning:[/yellow] git was not found, so files it ignores (such as __pycache__) count as part of this project's skills.")
    if ctx.left_out:
        err.print(f"[yellow]note:[/yellow] {len(ctx.left_out)} entries of {lk.REPO_LOCK_NAME} are not on this disk. This is a sparse checkout, so rigseal can't tell if they were deleted: they are kept as they are.")
    return ctx


def _load_to_write(home: Path, project: Path | None) -> Ctx:
    """Without the repo's signer list its lock can't be trusted, and writing it anew would lose what is in it."""
    ctx = load(home, project)
    if ctx.no_signers:
        raise _fail(ctx.no_signers)
    return ctx


def _say_unreadable(errors: dict[str, str]) -> None:
    for why in dict.fromkeys(errors.values()):
        agents = ", ".join(a for a, w in errors.items() if w == why)
        err.print(f"[yellow]left out {agents}:[/yellow] {safe(why)}")


def change_findings(ctx: Ctx, found: list[lk.Change]) -> dict[str, list[Finding]]:
    """Findings on added or changed items, plus R1 for any MCP drift, keyed by item key."""
    by_key: dict[str, list[Finding]] = {}
    for f in rules.scan(ctx.items):
        by_key.setdefault(f.key, []).append(f)
    kinds = {k: e["kind"] for part in (ctx.current.repo, ctx.current.machine, ctx.current.local) for k, e in part.items()}
    locked = [ctx.repo.items if ctx.repo else {}] + ([ctx.machine.items, *ctx.machine.projects.values()] if ctx.machine else [])
    for part in locked:
        kinds.update({k: e["kind"] for k, e in part.items() if k not in kinds})
    out: dict[str, list[Finding]] = {}
    for c in found:
        r1 = rules.r1_mcp_drift(c.key, kinds.get(c.key, ""), c.status)
        here = ([r1] if r1 else []) + (by_key.get(c.key, []) if c.status != "removed" else [])
        if here:
            out[c.key] = here
    return out


SEV_STYLE = {"high": "red", "medium": "yellow", "low": "dim"}


def finding_line(f: Finding) -> str:
    return f"[{SEV_STYLE[f.severity]}]{f.severity.upper():6}[/] {f.rule:4} {safe(f.message)}"


def print_changes(found: list[lk.Change], findings: dict[str, list[Finding]], all_files: bool = False) -> None:
    marks = {"added": "[green]+[/green]", "removed": "[red]-[/red]", "changed": "[yellow]~[/yellow]", "outdated": "[yellow]~[/yellow]", "unaccepted": "[yellow]?[/yellow]"}
    for c in found:
        out.print(f"{marks[c.status]} {safe(c.key)}  [dim]({STATUS.get(c.status) or f'{c.lock} lock, {c.status}'})[/dim]")
        for f in findings.get(c.key, []):
            out.print(f"    {finding_line(f)}")
        kind = c.key.split("/", 3)[2]
        if (c.status in ("added", "unaccepted") or (c.lock_unaccepted and c.status == "changed")) and (notes := _notes(kind, c.after)):
            out.print(f"    {safe(notes)}")
        if c.status == "outdated":
            out.print("    The files are as approved, but what the lock says about them is not what rigseal reads now.")
            out.print("    An older rigseal wrote the entry, or someone edited it. `rigseal approve` writes it again.")
        elif c.status != "changed":
            continue
        if c.lock_unaccepted:
            out.print("    What the repo's lock has isn't approved on this machine either, so look at the whole item, not only at this:")
        groups = (("changed", c.files_changed), ("new" if kind == "settings" else "new file", c.files_added), ("gone", c.files_removed))
        if kind == "settings" and c.files_removed == [c.key.rsplit("/", 1)[-1]] and not c.files_changed:
            if c.status == "outdated":
                continue
            out.print(f"    An older rigseal recorded this file as a whole. It has changed since you approved it, but what can't be told. It sets: {safe(', '.join(c.files_added)) or 'nothing that counts'}")
        elif kind == "plugin" and not all_files:  # a plugin update touches many files; what it can now do matters more
            counts = ", ".join(f"{len(files)} {label}" for label, files in groups if files)
            if counts:
                out.print(f"    files: {counts} [dim](`rigseal diff --files` lists them)[/dim]")
            if not c.capabilities:
                out.print("    [dim]no new capabilities detected[/dim]")
        else:
            for label, files in groups:
                for f in files:
                    out.print(f"    {label}: {safe(f)}")
        for line in c.capabilities:
            out.print(f"    [bold]{safe(line)}[/bold]")
        other = [d for d in c.details_changed if d != "capabilities"]
        for d in other:
            out.print(f"    {safe(_detail_change(d, c.before.get(d), c.after.get(d)))}")
        if kind == "mcp" and c.status == "changed":  # the lock has one hash for all that isn't shown, so it can't say what of it changed
            if set(other) - lk.LABELS:
                out.print("    its args, env values or other settings may have changed too")
            else:
                out.print(f"    same {'package' if 'package' in c.after else 'command' if 'command' in c.after else 'host'}; its args, env values or other settings changed")


def _detail_change(name: str, old: Any, new: Any) -> str:
    """One line for a detail that changed, with both values. Details never hold secrets."""
    label = name.removesuffix("_keys").replace("_", " ")
    if isinstance(old or [], list) and isinstance(new or [], list) and (old or new):
        a, b = {str(v) for v in old or []}, {str(v) for v in new or []}
        return f"{label}: " + ", ".join([f"+ {v}" for v in sorted(b - a)] + [f"- {v}" for v in sorted(a - b)])
    return f"{label}: {'none' if old is None else old} -> {'none' if new is None else new}"


def _notes(kind: str, d: dict) -> str:
    parts = []
    if d.get("risky_keys"):
        parts.append("risky: " + ", ".join(d["risky_keys"]))
    if d.get("transport"):
        parts.append(d["transport"] + (f" {d['command']}" if d.get("command") else "") + (f" {d['host']}" if d.get("host") else ""))
    if d.get("package"):
        parts.append(d["package"])
    if d.get("env_keys"):
        parts.append("env: " + ", ".join(d["env_keys"]))
    if d.get("version"):
        parts.append(f"v{d['version']}")
    if d.get("link"):
        parts.append(f"-> {d['link']}")
    if d.get("enabled") is False:
        parts.append("disabled")
    if d.get("missing"):
        parts.append("install folder missing")
    if kind == "skill" and not d.get("has_skill_md"):
        parts.append("no SKILL.md")
    return "; ".join(parts)


def _off(target: hook_config.Target) -> str | None:
    try:
        return hook_config.turned_off(target)
    except CollectError:  # that agent's settings can't be read: said already
        return None


def _say_what_is_off(home: Path) -> None:
    for target in hook_config.targets(home):
        if setting := _off(target):
            out.print(f"[yellow]warning:[/yellow] {target.agent} does not run rigseal's hooks: {setting} in your settings turns them off, so rigseal blocks nothing there.")


def _hook_state(target: hook_config.Target) -> str:
    if setting := hook_config.turned_off(target):
        return f"[red]turned off[/red] by {setting} in your settings, so nothing is blocked"
    if not hook_config.missing(target):
        return "[green]on[/green]" + (" (trust it in Codex: /hooks)" if target.agent == "codex" else "")
    return "[yellow]out of date[/yellow], run `rigseal setup`" if hook_config.installed(target) else "[yellow]missing[/yellow]"


def _print_summary(ctx: Ctx) -> None:
    by_agent = Counter(i.agent for i in ctx.items)
    out.print(f"{len(ctx.items)} items: " + ", ".join(f"{agent} {n}" for agent, n in sorted(by_agent.items())))
    if ctx.machine is None:
        out.print("locks: [yellow]not set up[/yellow], run `rigseal setup`")
    else:
        found, note = drift(ctx)
        if note:
            out.print(f"[red]signature:[/red] {safe(note)}")
        outdated = sum(c.status == "outdated" for c in changes(ctx, repo_only=False))
        counts = [f"[yellow]{len(found)} changed[/yellow]" if found else "[green]0 changed[/green]"]
        counts += [f"[yellow]{outdated} outdated[/yellow]"] if outdated else []
        out.print("locks: " + ", ".join(counts) + (", run `rigseal diff`" if found or outdated else ""))
    counts = Counter(f.severity for f in rules.scan(ctx.items))
    out.print("findings: " + ", ".join(f"{counts[s]} {s}" for s in rules.SEVERITIES) + (", run `rigseal scan`" if counts else ""))
    try:
        hook_state = [f"{t.agent} {_hook_state(t)}" for t in hook_config.targets(ctx.home)]
    except CollectError as e:
        hook_state = [f"[red]unreadable[/red]: {safe(e)}"]
    if hook_state:
        out.print("hooks: " + ", ".join(hook_state))


@app.command()
def status(
    project: ProjectOpt = None,
    show_all: Annotated[bool, typer.Option("--all", help="List every item.")] = False,
    as_json: JsonOpt = False,
    home: HomeOpt = Path.home(),
) -> None:
    """Sum up what your agents load and whether it changed. --all lists every skill, plugin, hook and MCP server."""
    if not show_all and not as_json:
        ctx = load(home, project)
        _print_summary(ctx)
        raise typer.Exit(2 if ctx.unreadable else 0)
    home, proj = _paths(home, project)
    errors: dict[str, str] = {}
    items = inventory(home, proj, errors)
    _say_unreadable(errors)

    if as_json:
        typer.echo(json.dumps([i.to_dict() for i in items], indent=2))
        raise typer.Exit(2 if errors else 0)

    table = Table(show_lines=False)
    for col in ("agent", "scope", "kind", "name", "files", "hash", "notes"):
        table.add_column(col, overflow="fold")
    for i in items:
        table.add_row(i.agent, i.scope, i.kind, safe(i.name), str(len(i.files)), i.sha256[:12], safe(_notes(i.kind, i.details)))
    out.print(table, soft_wrap=False)
    typer.echo(f"{len(items)} items")
    raise typer.Exit(2 if errors else 0)


@app.command()
def diff(
    project: ProjectOpt = None,
    repo_only: RepoOpt = False,
    all_files: Annotated[bool, typer.Option("--files", help="List every file of a changed plugin.")] = False,
    as_json: JsonOpt = False,
    home: HomeOpt = Path.home(),
) -> None:
    """Show what changed since the last approve."""
    ctx = load(home, project)
    problems = distrust(ctx)
    found = changes(ctx, repo_only)
    findings = change_findings(ctx, found)
    if as_json:
        typer.echo(json.dumps([{**c.to_dict(), **_findings_json(findings, c.key)} for c in found], indent=2))
    else:
        for p in problems:
            out.print(f"[red]signature:[/red] {safe(p)}")
        if found:
            print_changes(found, findings, all_files)
        else:
            out.print("no other drift" if ctx.unreadable else "no drift")
    if ctx.unreadable:
        raise typer.Exit(2)


def _findings_json(findings: dict[str, list[Finding]], key: str) -> dict:
    return {"findings": [f.to_dict() for f in findings[key]]} if key in findings else {}


@app.command()
def check(
    project: ProjectOpt = None,
    repo_only: RepoOpt = False,
    require_signature: Annotated[bool, typer.Option("--require-signature", help="Fail if a lock is unsigned.")] = False,
    allowed_signers: AllowedSignersOpt = None,
    as_json: JsonOpt = False,
    as_sarif: SarifOpt = False,
    home: HomeOpt = Path.home(),
) -> None:
    """Exit 0 if nothing changed and signatures are valid, 1 if not, 2 on error."""
    ctx = load(home, project)
    if ctx.unreadable:  # nobody can say nothing changed
        raise typer.Exit(2)
    problems = signature_problems(ctx, repo_only, require_signature, allowed_signers)
    distrust(ctx, allowed_signers, require_signature)  # so the report shows everything the bad lock would have approved
    found = changes(ctx, repo_only)
    findings = change_findings(ctx, found)
    if as_sarif:
        flat = [f for fs in findings.values() for f in fs]
        typer.echo(json.dumps(sarif.report(ctx.items, flat, found, ctx.project, problems), indent=2))
    elif as_json:
        changes_json = [{**c.to_dict(), "sha256": c.sha256, **_findings_json(findings, c.key)} for c in found]
        typer.echo(json.dumps({"changes": changes_json, "signature_problems": problems}, indent=2))
    else:
        for p in problems:
            out.print(f"[red]signature:[/red] {safe(p)}")
        print_changes(found, findings)
        out.print(f"{len(found)} change(s), {len(problems)} signature problem(s)" if found or problems else "ok")
    if found or problems:
        raise typer.Exit(1)


def _save(lock: lk.Lock, key: Path | None, signer: str) -> str:
    """Write the lock, signed if there is a key. Without one an old signature is removed, since it no longer matches."""
    lock.signed_by = signer if key else None
    if key is None:
        lock.write()
        lock.sig_path.unlink(missing_ok=True)
        return f"wrote {safe(lock.path)} [yellow](unsigned)[/yellow]"
    lock.write(lambda path: signing.sign(path, key))
    also = f" (commit {lock.sig_path.name} with it)" if lock.path.name == lk.REPO_LOCK_NAME else ""
    return f"wrote and signed {safe(lock.path)}{also}"


def _approved(ctx: Ctx, keys: set[str] | None, who: str, keep: Set[str] = frozenset()) -> list[lk.Lock]:
    """The locks as they are once `keys` (all if None) are approved. Only those that change. Repo lock entries in `keep` stay as written."""
    when, out, keep = lk.now(), [], keep | ctx.left_out
    if ctx.unreadable:  # what an unreadable config held is not gone: leave its entries alone
        known = {*ctx.current.repo, *ctx.current.machine, *ctx.current.local}
        for part in (ctx.repo.items if ctx.repo else {}, *((ctx.machine.items, *ctx.machine.projects.values()) if ctx.machine else ())):
            known |= set(part)
        keys = {k for k in (known if keys is None else keys) if k.split("/", 1)[0] not in ctx.unreadable}
    if ctx.project and (ctx.repo or ctx.current.repo):
        old = ctx.repo or lk.Lock(lk.repo_lock_path(ctx.project))
        chosen = keys if not keep else (set(old.items) | set(ctx.current.repo) if keys is None else keys) - keep
        new_items = lk.apply(old.items, ctx.current.repo, chosen, who, when)
        if new_items != old.items:  # nothing of this project approved: leave the repo without a lock
            out.append(lk.Lock(old.path, new_items, signed_by=old.signed_by))

    old_m = ctx.machine or lk.Lock(lk.machine_lock_path(ctx.home))
    new_m = lk.apply(old_m.items, ctx.current.machine, keys, who, when)
    projects, accepted = dict(old_m.projects), dict(old_m.accepted)
    if ctx.project:
        if mine := lk.accept(accepted.get(ctx.repo_key, {}), {**ctx.current.repo, **ctx.current.local}, keys):
            accepted[ctx.repo_key] = mine
        entries = lk.apply(projects.get(ctx.project_key, {}), ctx.current.local, keys, who, when)
        if entries:
            projects[ctx.project_key] = entries
        else:
            projects.pop(ctx.project_key, None)
    if ctx.machine is None or (new_m, projects, accepted) != (old_m.items, old_m.projects, old_m.accepted):
        out.append(lk.Lock(old_m.path, new_m, projects, old_m.signed_by, accepted))
    return out


def _full_key(given: str, pending: list[lk.Change], items: list[Item]) -> str:
    """A pending change can be named by its last part (`db`) when only one has it."""
    if given in {c.key for c in pending} | {lk.item_key(i) for i in items}:
        return given
    hits = [c.key for c in pending if c.key.split("/", 3)[3] == given]
    if len(hits) > 1:
        raise _fail(f"{given} matches {', '.join(hits)}. Use the full key.")
    return hits[0] if hits else given


def _interactive() -> bool:
    return sys.stdin.isatty()


def _require_person() -> None:
    """Approving is a human decision. An agent running rigseal through a tool call has no terminal.
    CI and scripts can opt out with RIGSEAL_NONINTERACTIVE=1. See docs/threat-model.md for what this does not stop."""
    if os.environ.get("RIGSEAL_NONINTERACTIVE") == "1":
        return
    if not _interactive():
        raise _fail("this needs a person at a terminal.")


def _without_key(ctx: Ctx) -> str:
    """What to do when signing fails. Once your machine lock has to be signed, going on without is a decision for good."""
    signers = lk.rigseal_dir(ctx.home) / "allowed_signers"
    if not signers.exists():
        return "To go on without signing, pass --no-sign."
    # With a machine lock there, the list goes last: without it a signed lock counts for nothing, nor do its approvals.
    stop = "run `rigseal approve --no-sign --allow-unsigned` and do what it says" if ctx.machine else f"delete {signers} and pass --no-sign"
    return f"Unlock the key, or load it with `ssh-add`, and run it again. To stop signing for good, {stop}."


def _own_signer(ctx: Ctx, key: Path | None, no_sign: bool) -> str | None:
    """The line that makes ~/.rigseal/allowed_signers trust the key you sign with, when no signer list exists yet.
    Without one, locks signed with this key would fail their own check and approve nothing. Worked out before
    anything is written, so a key that can't be read stops the command early."""
    signers = lk.rigseal_dir(ctx.home) / "allowed_signers"
    sign_key = None if no_sign else signing.signing_key(key, ctx.project)
    if sign_key is None or signers.exists():
        return None
    who = signing.identity(ctx.project)
    if not who.isprintable() or any(ch in who for ch in ' ,*?!"'):  # ssh-keygen reads those as separators or patterns
        raise _fail(f"can't sign as {who!r} (your git user.email): it has spaces or pattern characters. Fix it, or pass --no-sign.")
    try:
        return f'{who} namespaces="{signing.NAMESPACE}" {signing.public_key(sign_key)}\n'
    except SignError as e:
        raise _fail(f"{e}. {_without_key(ctx)}") from e


def _to_sign(ctx: Ctx, everything: bool) -> list[lk.Lock]:
    """Locks nobody signed yet. The repo lock holds what teammates wrote, so it only counts when you approve everything:
    a signature must not cover what you were not shown. One that `distrust` emptied must not be written that way."""
    locks = (ctx.repo if everything and not ctx.unreadable else None, ctx.machine)
    return [lock for lock in locks if lock and not lock.signed_by and lock == lk.read_lock(lock.path)]


def _drops_other_projects(ctx: Ctx, lock: lk.Lock) -> bool:
    """Writing this lock loses what the one on disk holds for other projects, because its signature no longer passes."""
    old = lk.read_lock(lock.path)
    return bool(old and {*old.accepted, *old.projects} - {*lock.accepted, *lock.projects, ctx.repo_key, ctx.project_key})


def _of_this_project(ctx: Ctx, lock: lk.Lock) -> set[str]:
    return {*lock.items, *lock.projects.get(ctx.project_key, {}), *lock.accepted.get(ctx.repo_key, {})}


def _refuse_to_lose(ctx: Ctx, todo: list[lk.Lock]) -> None:
    """A lock that isn't trusted, or that `init --force` replaces, is written from nothing. What it holds of a config that
    can't be read now, or that isn't on this disk, would be gone unseen."""
    lost = set()
    for lock in todo:
        if old := lk.read_lock(lock.path):
            held = _of_this_project(ctx, old) - _of_this_project(ctx, lock)
            lost |= {k for k in held if k.split("/", 1)[0] in ctx.unreadable or (lock.path.name == lk.REPO_LOCK_NAME and k in ctx.left_out)}
    if lost:
        raise _fail(
            f"nothing was written: the lock would start from nothing, and what it says about these can't be compared here: {', '.join(sorted(lost))}. "
            "Fix the config that can't be read, or do this in a full checkout. If only the lock's .sig is missing or wrong, put that back."
        )


def _say_side_effects(ctx: Ctx, lock: lk.Lock, accepted: dict[str, dict], sign: bool) -> None:
    """What writing this lock does besides what you approved. `accepted` is what this machine accepts of the repo once done."""
    old = lk.read_lock(lock.path)
    if _drops_other_projects(ctx, lock):
        out.print("[yellow]warning:[/yellow] this replaces the old machine lock, so what you approved in other projects is gone. Approve it again there.")
    if lock.path.name != lk.REPO_LOCK_NAME:
        return
    if old and (gone := sorted((set(old.items) - set(lock.items)) & set(ctx.current.repo))):
        out.print(f"[yellow]warning:[/yellow] the old {lk.REPO_LOCK_NAME} was not trusted. No longer in it until you approve them: {safe(', '.join(gone))}")
    if sign and (waiting := sorted(c.key for c in lk.unaccepted(accepted, lock.items))):
        out.print(f"[yellow]warning:[/yellow] your signature on {lk.REPO_LOCK_NAME} also covers what is in it but not approved here: {safe(', '.join(waiting))}")


def _run_approve(ctx: Ctx, keys: set[str] | None, key: Path | None, no_sign: bool, allow_unsigned: bool) -> None:
    sign_key = None if no_sign else signing.signing_key(key, ctx.project)
    who = signing.identity(ctx.project)
    everything = keys is None
    if ctx.machine:
        if keys is None:  # a local item accepted in another worktree is not pending, but belongs to this one too
            keys = {c.key for c in changes(ctx, repo_only=False)} | set(ctx.current.local) - set(ctx.machine.projects.get(ctx.project_key, {}))
        try:
            reread_machine(ctx)
        except CollectError as e:
            raise _fail(str(e)) from e
    todo, unsigned, outdated = _approved(ctx, keys, who), [], []
    listed = bool(ctx.project and (ctx.project / SIGNERS).is_file())  # there an unsigned lock would approve nothing
    if sign_key is None and (listed or not allow_unsigned) and ctx.repo and ctx.repo.signed_by:
        # The signed lock stays as it is: accept the entries here, and leave what is new in it to someone who signs.
        old, current = ctx.repo.items, ctx.current.repo
        would = next((lock.items for lock in todo if lock.path.name == lk.REPO_LOCK_NAME), old)
        only_notes = {k for k, e in old.items() if k in current and lk.same_item(e, current[k])}
        only_notes |= {c.key for c in changes(ctx, repo_only=True) if c.status == "outdated"}  # also what 0.2.0 wrote in another form
        rewritten = {k for k in {*old, *would} if old.get(k) != would.get(k)}
        unsigned, outdated = sorted(rewritten - only_notes), sorted(rewritten & only_notes)
        todo = _approved(ctx, keys, who, keep={*old, *current})
    signer = _own_signer(ctx, key, no_sign)
    if sign_key and (key or signer):  # you named a key: sign what isn't signed yet, too. A new signer list asks for a signed machine lock
        paths = {lock.path for lock in todo}
        todo += [lock for lock in _to_sign(ctx, everything=bool(key) and everything) if lock.path not in paths]
    signed = [lock for lock in todo if lock.signed_by]
    if sign_key is None and signed and not allow_unsigned:
        # With --allow-unsigned the repo's lock is written too, so say so before anyone passes it.
        paths = [str(lock.path) for lock in signed] + ([str(ctx.repo.path)] if unsigned and not listed and ctx.repo else [])
        raise _fail(
            f"{' and '.join(paths)} {'are' if len(paths) > 1 else 'is'} signed; approving without a key would drop the signature. "
            "Pass --key, or --no-sign --allow-unsigned if that is what you want."
        )
    _refuse_to_lose(ctx, todo)
    try:
        machine = next((lock for lock in todo if lock.path.name != lk.REPO_LOCK_NAME), ctx.machine)
        for lock in sorted(todo, key=lambda lock: lock.path.name == lk.REPO_LOCK_NAME):  # yours first: a repo can be read-only
            _say_side_effects(ctx, lock, machine.accepted.get(ctx.repo_key, {}) if machine else {}, sign=sign_key is not None)
            name = signing.listed_as(lk.rigseal_dir(ctx.home) / "allowed_signers", sign_key, who) if sign_key and lock.path.name != lk.REPO_LOCK_NAME else who
            out.print(_save(lock, sign_key, name))
            if signer:  # once a signing worked: a list with no signed lock behind it would fail every later check
                signers = lk.rigseal_dir(ctx.home) / "allowed_signers"
                signers.parent.mkdir(parents=True, exist_ok=True)
                signers.write_text(signer, encoding="utf-8")
                out.print(f"trusting your signing key in {safe(signers)}")
                signer = None
    except SignError as e:
        raise _fail(f"{e}. {_without_key(ctx)}") from e
    except CollectError as e:
        raise _fail(str(e)) from e
    if todo and sign_key is None and not no_sign and signing.inline_key(ctx.project):
        out.print("Git signs with a key kept in its config, not a file. To sign with it, save the public key to a file and run `rigseal approve --key <file>.pub`: ssh-agent does the rest.")
    _warn_if_unverifiable(ctx, [lock.path for lock in todo])
    if outdated and not unsigned:
        out.print(f"{lk.REPO_LOCK_NAME} is signed and describes {safe(', '.join(outdated))} in an outdated way. Only someone who signs can write that again: ask them to run `rigseal approve` and commit.")
    if unsigned and ctx.repo and ctx.project:
        raise _fail(
            f"{lk.REPO_LOCK_NAME} is signed, and writing it without a key would drop the signature. It still needs: {', '.join(unsigned)}. "
            "Until then calls to a new or changed server stay denied. Ask someone who signs to approve and commit, or pass --key" + ("." if listed else ", or --no-sign --allow-unsigned if you want it unsigned.")
        )


def _warn_if_unverifiable(ctx: Ctx, written: list[Path]) -> None:
    """Say so now if a lock just written won't pass its own check: a new key or another git email than the signer list
    knows, or no signature where a list asks for one."""
    for path in written:
        lock = lk.read_lock(path)
        if lock is None:
            continue
        for problem in lock_problems(ctx, lock, False):
            out.print(f"[yellow]warning:[/yellow] {safe(problem)}")
            if not lock.signed_by:
                out.print("    Until then it approves nothing. `rigseal approve --key <your SSH key>` signs it.")
                continue
            where = Path(".rigseal/allowed_signers") if lock.path.name == lk.REPO_LOCK_NAME else lk.rigseal_dir(ctx.home) / "allowed_signers"
            out.print(f"    It is signed by {safe(lock.signed_by)} and approves nothing until {safe(where)} lists that email with its key.")


@app.command()
def init(
    project: ProjectOpt = None,
    force: Annotated[bool, typer.Option("--force", help="Overwrite existing locks.")] = False,
    key: KeyOpt = None,
    no_sign: NoSignOpt = False,
    allow_unsigned: AllowUnsignedOpt = False,
    home: HomeOpt = Path.home(),
) -> None:
    """Write the machine lock, and the repo lock if this project has agent config."""
    ctx = _load_to_write(home, project)
    _require_person()
    existing = [str(lock.path) for lock in (ctx.repo, ctx.machine) if lock]
    if ctx.repo and not ctx.machine and not force:  # a clone: that lock belongs to its reviewers
        raise _fail(f"{ctx.repo.path} already exists, and rigseal is not set up on this machine. Run `rigseal setup`: it leaves that lock as it is.")
    if existing and not force:
        raise _fail(f"lock already exists: {', '.join(existing)}. Use `rigseal approve`, or --force.")
    old_repo, old_machine = ctx.repo, ctx.machine
    if (old_repo and old_repo.signed_by) or (old_machine and old_machine.signed_by):
        sign_key = None if no_sign else signing.signing_key(key, ctx.project)
        listed = old_repo and old_repo.signed_by and ctx.project and (ctx.project / SIGNERS).is_file()
        if sign_key is None and (listed or not allow_unsigned):
            raise _fail("the existing lock is signed; --force without a key would drop the signature. Pass --key" + ("." if listed else ", or --no-sign --allow-unsigned."))
    ctx.repo = ctx.machine = None
    _run_approve(ctx, None, key, no_sign, allow_unsigned=True)


@app.command()
def setup(
    project: ProjectOpt = None,
    key: KeyOpt = None,
    no_sign: NoSignOpt = False,
    yes: Annotated[bool, typer.Option("--yes", "-y", help="Don't ask.")] = False,
    remove: Annotated[bool, typer.Option("--remove", help="Turn rigseal off: take its hooks out. Locks are kept.")] = False,
    home: HomeOpt = Path.home(),
) -> None:
    """Turn rigseal on: add its hooks to the agents you use and lock what they load today."""
    _require_person()
    if remove:
        _remove_hooks(home.expanduser().resolve(), yes)
        return
    try:
        bad = planted_lock_dir(home, project or current_folder())
    except CollectError as e:
        raise _fail(str(e)) from e
    if bad:  # the hooks would deny every MCP call
        raise _fail(f"{bad}. Point RIGSEAL_DIR at an absolute folder outside the project.")
    if shutil.which("rigseal") is None:  # the hooks call `rigseal` by name; without it the MCP gate would silently not run
        raise _fail("`rigseal` is not on your PATH, so the hooks could not run. Install it with `uv tool install`, see the README.")
    if hook_config.throwaway(shutil.which("rigseal")):
        raise _fail("this rigseal runs from a cache (uvx does that). Once the cache is cleaned, the hooks would fail and block every MCP call. Install it with `uv tool install`, see the README, then run `rigseal setup`.")
    ctx = _load_to_write(home, project)
    todo, skipped, on = [], False, False
    for target in hook_config.targets(ctx.home):
        try:
            events = hook_config.missing(target)
            why = hook_config.refuses(target) if events else None
        except CollectError as e:
            events, why = [], str(e)
        if why:  # say a file with comments: that must not keep the other agents unprotected
            skipped = True
            err.print(f"[yellow]skipped {target.agent}:[/yellow] {safe(why)}")
        elif events:
            todo.append((target, events))
        else:
            on = True
    fresh = ctx.machine is None
    if skipped and not todo and not on:
        raise _fail("that leaves no agent to set up, so nothing was changed.")
    if not todo and not fresh:
        if skipped:
            raise typer.Exit(2)
        out.print("already set up. `rigseal status` shows where things stand.")
        _say_what_is_off(ctx.home)
        if key and not no_sign:
            out.print("To sign your locks with that key: `rigseal approve --key <key>`.")
        if waiting := len(drift(ctx)[0]):
            out.print(f"{waiting} change(s) are waiting: look with `rigseal diff`, accept with `rigseal approve`.")
        return
    if fresh:
        _own_signer(ctx, key, no_sign)  # a signing key that can't be read stops here, before any file changes

    for target, events in todo:
        verb = "update" if hook_config.installed(target) else "add"
        out.print(f"{verb} {target.agent} hooks in {safe(target.path)}: {', '.join(events)}")
    left: set[str] = set()
    if fresh:
        for problem in distrust(ctx):
            err.print(f"[yellow]signature:[/yellow] {safe(problem)}")
        if ctx.repo:  # it belongs to the repo's reviewers, so it stays as it is: accept what it lists, leave the rest pending
            left = {c.key for c in changes(ctx, repo_only=True)}
        accepted = [i for i in ctx.items if lk.item_key(i) not in left]
        out.print(f"lock {len(accepted)} of the {len(ctx.items)} items your agents load today" if left else f"lock the {len(accepted)} items your agents load today")
        if brought := [i for i in accepted if i.kind == "mcp" and i.scope == "project"]:
            out.print("which allows this project's MCP servers:")
            for i in brought:
                out.print(f"    {safe(lk.item_key(i))}  {safe(_notes(i.kind, i.details))}")
        high = [f for f in rules.scan(accepted) if f.severity == "high"]
        if high:  # locking approves them, so show them before asking
            out.print(f"[yellow]{len(high)} high finding(s) in what would be locked:[/yellow]")
            for f in high:
                out.print(f"    {safe(f.key)}  {finding_line(f)}")
    if not yes and os.environ.get("RIGSEAL_NONINTERACTIVE") != "1" and not typer.confirm("Go ahead?", default=True):
        raise typer.Exit(1)

    distrust(ctx)
    pending = {c.key for c in changes(ctx, repo_only=False) if c.status != "outdated"} if ctx.machine else set()  # outdated: as approved, noted by 0.2.0
    failed = skipped
    for target, _ in list(todo):
        try:
            hook_config.add(target)
        except CollectError as e:  # keep going: hooks without a machine lock would deny every MCP call
            err.print(f"[red]error:[/red] no hooks for {target.agent}: {safe(e)}")
            todo = [(t, events) for t, events in todo if t is not target]
            failed = True
            continue
        if _off(target):  # said below
            continue
        out.print(f"[green]hooks on[/green] for {target.agent}")
        if target.agent == "codex":
            out.print("Codex skips a new or changed hook until you trust it: start Codex and run /hooks.")
    _say_what_is_off(ctx.home)
    if not fresh:
        _approve_own_hooks(ctx.home, project, {t.path for t, _ in todo}, pending, key, no_sign)
        if failed:
            raise typer.Exit(2)
        return

    try:
        ctx = load(home, project)  # the settings just changed, and the lock must include the new hooks
        keys = None
        if ctx.repo:
            distrust(ctx)
            keys = set(ctx.current.machine) | set(ctx.current.local)
            keys |= set(ctx.current.repo) - left - {c.key for c in changes(ctx, repo_only=True)}
        _run_approve(ctx, keys, key, no_sign, allow_unsigned=True)
    except BaseException:  # a key that can't sign now, or Ctrl-C at its passphrase
        if todo and not lk.machine_lock_path(ctx.home).exists():
            err.print("No lock was written. The hooks come out again: without a lock they would block every MCP call.")
            _take_out([t for t, _ in todo])
        raise
    if left:
        out.print(f"{len(left)} change(s) are waiting: look with `rigseal diff`, accept with `rigseal approve`.")
    if failed:
        raise typer.Exit(2)


def _approve_own_hooks(home: Path, project: Path | None, files: set[Path], pending: set[str], key: Path | None, no_sign: bool) -> None:
    """You just agreed to these hooks, so accept the settings files they went into, if nothing else was pending there."""
    ctx = load(home, project)
    distrust(ctx)
    now = {c.key for c in changes(ctx, repo_only=False)}
    paths = {lk.item_key(i) for i in ctx.items if i.kind == "settings" and Path(i.path) in files}
    signed = ctx.machine is not None and ctx.machine.signed_by
    if (mine := (now & paths) - pending) and (not signed or (not no_sign and signing.signing_key(key, ctx.project))):
        _run_approve(ctx, mine, key, no_sign, allow_unsigned=False)
        now -= mine
    if now:
        out.print(f"{len(now)} change(s) are waiting: look with `rigseal diff`, accept with `rigseal approve`.")


def _take_out(targets: list[hook_config.Target]) -> bool:
    """False if a file couldn't be rewritten."""
    ok = True
    for target in targets:
        try:
            hook_config.remove(target)
            out.print(f"hooks off for {target.agent}")
        except CollectError:  # keep going: a hook left in another agent would go on denying its MCP calls
            err.print(f"[red]error:[/red] rigseal won't rewrite {safe(target.path)}. Remove the `{target.command}` hooks from it by hand.")
            ok = False
    return ok


def _remove_hooks(home: Path, yes: bool) -> None:
    """Hooks fail closed, so uninstalling rigseal without this would deny every MCP call."""
    todo = []
    for t in hook_config.targets(home):
        try:
            if hook_config.installed(t):
                todo.append(t)
        except CollectError:  # can't read it safely: still listed, so the user hears to fix it by hand
            todo.append(t)
    if not todo:
        out.print("nothing to remove: no agent runs rigseal's hooks.")
        return
    for target in todo:
        out.print(f"remove rigseal's hooks from {safe(target.path)}")
    if not yes and os.environ.get("RIGSEAL_NONINTERACTIVE") != "1" and not typer.confirm("Go ahead?", default=True):
        raise typer.Exit(1)
    failed = not _take_out(todo)
    out.print(f"The locks are kept in {safe(lk.rigseal_dir(home))}. `rigseal setup` turns it on again.")
    if failed:
        raise typer.Exit(2)


@app.command()
def approve(
    keys: Annotated[list[str] | None, typer.Argument(help="Item keys to approve (default: all changes).")] = None,
    project: ProjectOpt = None,
    key: KeyOpt = None,
    no_sign: NoSignOpt = False,
    allow_unsigned: AllowUnsignedOpt = False,
    yes: Annotated[bool, typer.Option("--yes", "-y", help="Don't ask; approve all that `rigseal diff` shows, or the items named.")] = False,
    home: HomeOpt = Path.home(),
) -> None:
    """Accept the current state into the locks. Shows what you are approving and asks first."""
    _require_person()
    ctx = _load_to_write(home, project)
    problems = distrust(ctx)
    pending = changes(ctx, repo_only=False)
    wanted = {_full_key(k, pending, ctx.items) for k in keys} if keys else None
    if wanted and (unknown := wanted - {c.key for c in pending}):
        raise _fail(f"not a pending change: {', '.join(sorted(unknown))}. See `rigseal diff`.")
    if not pending and not (key and not no_sign and _to_sign(ctx, everything=wanted is None)):
        out.print("nothing to approve")
        return
    if pending and not yes and os.environ.get("RIGSEAL_NONINTERACTIVE") != "1":
        for p in problems:
            out.print(f"[red]signature:[/red] {safe(p)}")
        shown = [c for c in pending if wanted is None or c.key in wanted]
        print_changes(shown, change_findings(ctx, shown))
        if ctx.machine and _drops_other_projects(ctx, ctx.machine):
            out.print(f"[yellow]warning:[/yellow] going on starts a new machine lock, so what you approved in other projects will be gone. If {safe(lk.rigseal_dir(ctx.home) / 'allowed_signers')} only needs correcting, answer no and do that first.")
        if not typer.confirm(f"Approve {len(shown)} change(s)?", default=False):
            raise typer.Exit(1)
    _run_approve(ctx, wanted, key, no_sign, allow_unsigned)


@app.command()
def scan(
    project: ProjectOpt = None,
    fail_on: Annotated[str, typer.Option("--fail-on", help="Exit 1 at this severity or worse: high, medium, low, never.")] = "high",
    show_all: Annotated[bool, typer.Option("--all", help="Also show low findings.")] = False,
    as_json: JsonOpt = False,
    as_sarif: SarifOpt = False,
    home: HomeOpt = Path.home(),
) -> None:
    """Run the rules on everything your agents load, approved or not."""
    if fail_on not in (*rules.SEVERITIES, "never"):
        raise _fail("--fail-on must be high, medium, low or never")
    home, proj = _paths(home, project)
    errors: dict[str, str] = {}
    items = inventory(home, proj, errors)
    _say_unreadable(errors)
    findings = rules.scan(items)
    if as_sarif:
        typer.echo(json.dumps(sarif.report(items, findings, [], proj), indent=2))
    elif as_json:
        typer.echo(json.dumps([f.to_dict() for f in findings], indent=2))
    else:
        shown = [f for f in findings if show_all or fail_on == "low" or f.severity != "low"]
        grouped: dict[str, list[Finding]] = {}
        for f in shown:
            grouped.setdefault(f.key, []).append(f)
        for key, of_key in grouped.items():
            out.print(safe(key))
            for f in of_key:
                out.print(f"    {finding_line(f)}")
        counts = {s: sum(f.severity == s for f in findings) for s in rules.SEVERITIES}
        hidden = " (low hidden, --all shows them)" if len(shown) < len(findings) else ""
        out.print(", ".join(f"{n} {s}" for s, n in counts.items()) + hidden if findings else "no findings")
        if proj and not errors and not any(i.scope in ("project", "local") for i in items):
            out.print(f"nothing in this folder is where an agent loads it from ({safe(proj)}), so only your own config was scanned.")
    if errors:
        raise typer.Exit(2)
    if fail_on != "never" and any(rules.SEVERITIES.index(f.severity) <= rules.SEVERITIES.index(fail_on) for f in findings):
        raise typer.Exit(1)


@app.command()
def hook(
    agent: Annotated[str, typer.Argument(help="claude-code, cursor, codex, gemini-cli or copilot")],
    home: HomeOpt = Path.home(),
) -> None:
    """Run as an agent hook: reads the hook's JSON on stdin, prints the agent's JSON reply. `rigseal setup` adds it."""
    if agent not in AGENTS:
        raise _fail(f"agent must be one of: {', '.join(AGENTS)}")
    reply, problem, code = run_hook(agent, home, sys.stdin.buffer.read())
    if problem:
        typer.echo(problem, err=True)
    if reply is not None:
        typer.echo(reply)
    raise typer.Exit(code)


@app.command()
def watch(
    project: ProjectOpt = None,
    interval: Annotated[float, typer.Option("--interval", help="Seconds between file checks.")] = 0.5,
    rescan: Annotated[float, typer.Option("--rescan", help="Seconds between full checks when no file changed.")] = 30.0,
    home: HomeOpt = Path.home(),
) -> None:
    """Watch your agent setup and print drift the moment it appears. Ctrl-C to stop."""
    state: dict = {}

    def say_once(note: str | None) -> None:
        if note and note != state.get("note"):
            out.print(f"[yellow]{safe(note)}[/yellow]")
        state["note"] = note

    def check() -> wt.Result:
        last, errors = state.get("result") or wt.Result([], [], {}), {}
        try:
            ctx = load_ctx(home, project, errors)
        except CollectError as e:  # e.g. a lock caught half-written: keep the last result, try again
            say_once(f"error: {e}")
            return last
        found, note = drift(ctx)
        say_once("; ".join([*(f"left out {agent}: {why}" for agent, why in errors.items()), *([note] if note else [])]))
        current = {**ctx.current.repo, **ctx.current.machine, **ctx.current.local}
        locks = [lk.machine_lock_path(ctx.home)] + ([lk.repo_lock_path(ctx.project)] if ctx.project else [])
        shas = {c.key: current.get(c.key, {}).get("sha256") for c in found}
        # What can't be compared right now is neither approved nor reverted.
        kept = [c for c in last.found if ctx.machine is None or c.key.split("/", 1)[0] in errors]
        found, shas = [*found, *kept], shas | {c.key: last.shas.get(c.key) for c in kept}
        # A broken config is no item, so its file isn't watched. Broken from the start: look every time until it is fixed.
        paths = [] if errors and not last.paths else wt.watched_paths(ctx.items, locks + (last.paths if errors else []))
        state["ctx"], state["result"] = ctx, wt.Result(paths, found, shas)
        return state["result"]

    watcher = wt.Watcher(check, rescan=rescan)
    out.print(f"watching, file check every {interval}s. Ctrl-C to stop.")
    try:
        while True:
            if tick := watcher.poll():
                new, cleared = tick
                stamp = datetime.now().strftime("%H:%M:%S")
                if new:
                    out.print(f"[bold]{stamp}[/bold] drift:")
                    print_changes(new, change_findings(state["ctx"], new))
                for key in cleared:
                    out.print(f"[bold]{stamp}[/bold] [green]ok[/green] {safe(key)} (approved or reverted)")
            time.sleep(interval)
    except KeyboardInterrupt:
        out.print("stopped")
