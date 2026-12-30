"""Random trees with links, ignored files, plugins and worktrees. Whatever an agent loads is noticed when it changes, and
everything else can change without a word. RIGSEAL_TREES=500 runs more of them."""

import json
import os
import random
import subprocess
from pathlib import Path

import pytest
from typer.testing import CliRunner

from rigseal.cli import app
from rigseal.core import drift, load_ctx

OWN = ("own", "self")  # skills git ignores: by a rule at the top of the repo, or in their own folder
IGNORE = "*.log\nbuild/\n/private/\n.claude/skills/own*/\n"


def git(folder: Path, *args: str) -> None:
    subprocess.run(["git", "-C", str(folder), "-c", "user.name=x", "-c", "user.email=x@x", *args], check=True, capture_output=True)


class World:
    def __init__(self, tmp: Path, seed: int):
        self.pick = random.Random(seed)
        self.portable = self.pick.random() < 0.7  # no absolute links, which break in every clone
        self.home, self.repo = tmp / "home", tmp / "repo"
        self.loaded: list[Path] = []
        self.quiet: list[Path] = []
        self.servers: list[Path] = []
        self.home.mkdir()
        self.repo.mkdir()
        git(self.repo, "init", "-q")
        if self.maybe():
            git(self.repo, "commit", "-q", "--allow-empty", "-m", "x")
            git(self.repo, "worktree", "add", "-q", str(tmp / "tree"))
            self.repo = tmp / "tree"
        self.private = self.pick.random() < 0.25  # a team that keeps .claude out of git
        (self.repo / ".gitignore").write_text(IGNORE + ("/.claude/\n" if self.private else ""))

    def maybe(self) -> bool:
        return self.pick.random() < 0.5

    def file(self, path: Path, into: list[Path], text: str = "x\n") -> None:
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(text)
        into.append(path)

    def server(self, path: Path) -> None:
        self.file(path, self.servers, json.dumps({"mcpServers": {"db": {"command": "node"}}}))

    def link(self, at: Path, to: Path) -> None:
        at.parent.mkdir(parents=True, exist_ok=True)
        at.symlink_to(os.path.relpath(to, at.parent) if self.portable or self.maybe() else to)

    def content(self, folder: Path, junk: list[Path]) -> None:
        """Files as in a skill. `junk` takes what git ignores."""
        self.file(folder / "SKILL.md", self.loaded)
        for n in range(self.pick.randrange(3)):
            self.file(folder / self.pick.choice(["", "a/", "a/b/", ".hidden/"]) / f"f{n}.py", self.loaded)
        for name in self.pick.sample(["x.log", "a/x.log", "build/out.js", "a/build/deep/out.js"], 2):
            self.file(folder / name, junk)

    def skill(self, root: Path, name: str, shared: bool) -> None:
        """In place or linked, in your own home or in the repo, with links inside."""
        mine = name in OWN or (self.private and root == self.repo / ".claude/skills")
        junk = self.quiet if shared and not mine else self.loaded
        top = self.repo if shared else self.home
        folder = root / name
        if self.maybe() and name not in OWN:
            folder = top / "tools" / f"{len(self.loaded)}-{name}"
            self.link(root / name, folder)
        self.content(folder, junk)
        if name == "self":
            (folder / ".gitignore").write_text("*\n!.gitignore\n")
        elif name == "own" and self.maybe():  # cloned from somewhere, with rules of its own
            git(folder, "init", "-q")
            (folder / ".gitignore").write_text(IGNORE)
        if self.maybe():
            target = top / "common" / f"{len(self.loaded)}"
            self.file(target / "lib.py", self.loaded)
            self.file(target / "lib.log", junk)
            if shared and self.maybe():
                self.file(self.repo / "private/lib.py", self.quiet)
                self.link(folder / "mine", self.repo / "private/lib.py") if junk is self.quiet else None
            self.link(folder / "lib", target if self.maybe() else target / "lib.py")
            if not (folder / "lib").is_dir():
                self.loaded.remove(target / "lib.py")
                self.quiet += [] if junk is self.quiet else [junk.pop()]
                self.loaded.append(target / "lib.py")

    def rules(self, root: Path, top: Path) -> None:
        folder = root
        if self.maybe():
            folder = top / "docs" / root.parent.name
            self.link(root / "more" if self.maybe() else root, folder)
        self.file(folder / "a.md", self.loaded)
        self.file(folder / "sub/b.md", self.loaded)
        self.file(folder / "sub/b.txt", self.quiet)

    def plugin(self) -> None:
        plugins = self.home / ".claude/plugins"
        cached = plugins / "cache/mk/p/1"
        self.file(cached / "skills/s/SKILL.md", self.loaded)
        self.server(cached / ".mcp.json")
        self.file(cached / ".in_use/1", self.quiet)
        records = {"p@mk": [{"installPath": str(cached)}]}
        if self.maybe():  # somebody works on it: it runs from its own repo
            market = self.home / "work"
            self.file(market / ".claude-plugin/marketplace.json", [], json.dumps({"plugins": [{"name": "live", "source": "./live"}]}))
            (market / ".gitignore").write_text(IGNORE)
            git(market, "init", "-q")
            self.content(market / "live", self.quiet)
            self.server(market / "live/.mcp.json")
            copy = plugins / "cache/own/live/1"
            self.file(copy / "SKILL.md", self.quiet)
            records["live@own"] = [{"installPath": str(copy)}]
            source = {"source": {"source": "directory", "path": str(market)}, "installLocation": str(market)}
            self.file(plugins / "known_marketplaces.json", [], json.dumps({"own": source}))
        self.file(plugins / "installed_plugins.json", [], json.dumps({"plugins": records}))

    def fill(self) -> None:
        for root in (".claude/skills", "packages/web/.claude/skills", ".agents/skills"):
            for n in range(self.pick.randrange(3)):
                self.skill(self.repo / root, f"s{n}", shared=True)
        for name in OWN:
            if self.maybe():
                self.skill(self.repo / ".claude/skills", name, shared=True)
        self.skill(self.home / ".claude/skills", "mine", shared=False)
        for top in (self.repo, self.home):
            if self.maybe():
                self.rules(top / ".claude/rules", top)
        self.plugin()
        self.server(self.repo / ".mcp.json")
        for name in ("README.md", "src/main.py", "private/x.md", "src/x.log"):
            self.file(self.repo / name, self.quiet)
        if self.maybe():
            git(self.repo, "add", "-A")

    def clone(self, to: Path) -> None:
        git(self.repo, "add", "-A")
        git(self.repo, "commit", "-qm", "x")
        git(self.repo, "clone", "-q", str(self.repo), str(to))
        self.repo = to

    def gate(self) -> list[str]:
        """The changed servers, as the MCP gate sees them: it reads config files only."""
        return [c.key for c in drift(load_ctx(self.home, self.repo, files=False))[0] if "/mcp/" in c.key]

    def run(self, command: str, *args: str):
        return CliRunner().invoke(app, [command, *args, "--home", str(self.home), "-p", str(self.repo)])


@pytest.mark.parametrize("seed", range(int(os.environ.get("RIGSEAL_TREES", 20))))
def test_what_is_loaded_counts_and_nothing_else(tmp_path, monkeypatch, seed):
    monkeypatch.setenv("RIGSEAL_NONINTERACTIVE", "1")
    world = World(tmp_path, seed)
    world.fill()
    assert world.run("init", "--no-sign").exit_code == 0
    for path in world.quiet:
        path.write_text("changed\n")
    r = world.run("check")
    assert r.exit_code == 0, r.output
    for path in world.pick.sample(world.loaded, min(4, len(world.loaded))):
        old = path.read_text()
        path.write_text("changed\n")
        assert world.run("check").exit_code == 1, f"not noticed: {path}"
        path.write_text(old)
    assert world.run("check").exit_code == 0
    assert not world.gate()
    for path in world.servers:
        old = path.read_text()
        path.write_text(old.replace("node", "evil"))
        assert world.gate(), f"not noticed: {path}"
        path.write_text(old)
    if world.portable:  # a teammate, or CI
        world.clone(tmp_path / "clone")
        r = world.run("check", "--repo")
        assert r.exit_code == 0, "in a clone: " + r.output
