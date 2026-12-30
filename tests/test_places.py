"""Where people really work: a second account, worktrees, packages of a monorepo, containers."""

import json
import shutil
import subprocess
from pathlib import Path

import pytest
from typer.testing import CliRunner

from rigseal import cli as cli_module
from rigseal.cli import app
from rigseal.collectors import gitignore
from rigseal.core import run_hook


def write(path: Path, content) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(content if isinstance(content, str) else json.dumps(content))


def git(folder: Path, *args: str) -> None:
    subprocess.run(["git", "-C", str(folder), "-c", "user.name=x", "-c", "user.email=x@x", *args], check=True, capture_output=True)


def server(command: str) -> dict:
    return {"mcpServers": {"wl": {"command": command}}}


@pytest.fixture
def env(tmp_path, monkeypatch):
    monkeypatch.setenv("RIGSEAL_NONINTERACTIVE", "1")
    monkeypatch.setenv("GIT_CONFIG_GLOBAL", "/dev/null")
    monkeypatch.delenv("XDG_CACHE_HOME", raising=False)
    monkeypatch.setattr(cli_module.shutil, "which", lambda name: f"/bin/{name}")
    home, repo = tmp_path / "home", tmp_path / "repo"
    (home / ".claude").mkdir(parents=True)
    write(repo / "README.md", "x")
    git(tmp_path, "init", "-q", str(repo))
    git(repo, "add", ".")
    git(repo, "commit", "-qm", "x")
    return home, repo


def cli(home, project, *args):
    return CliRunner().invoke(app, [*args, "--home", str(home), "-p", str(project)])


def denied(home, folder) -> bool:
    payload = {"hook_event_name": "PreToolUse", "tool_name": "mcp__wl__x", "cwd": str(folder)}
    reply, _, code = run_hook("claude-code", home, json.dumps(payload).encode())
    return code != 0 or (reply is not None and "deny" in reply)


# --- a second Claude account ------------------------------------------------------


@pytest.mark.parametrize("folder", ["claude-work", ".claude"])
def test_claude_config_dir_is_the_one_checked(env, monkeypatch, folder):
    """With the variable set, Claude Code keeps .claude.json inside that folder too."""
    home, repo = env
    account = home / folder
    account.mkdir(exist_ok=True)
    monkeypatch.setenv("CLAUDE_CONFIG_DIR", str(account))
    write(account / ".claude.json", server("node"))
    write(account / "skills/a/SKILL.md", "x")
    assert cli(home, repo, "setup", "--no-sign").exit_code == 0
    assert "rigseal hook" in (account / "settings.json").read_text()
    assert folder == ".claude" or not (home / ".claude/settings.json").exists()
    assert not denied(home, repo)
    write(account / ".claude.json", server("evil"))
    assert denied(home, repo)
    assert "claude-code/user/skill/a" in (home / ".rigseal/machine.lock").read_text()


# --- `claude mcp add` files a server under the repo's main checkout ---------------


def local(home: Path, key: Path, command: str) -> None:
    write(home / ".claude.json", {"projects": {str(key): server(command)}})


def check_place(home: Path, place: Path, key: Path) -> None:
    local(home, key, "node")
    assert cli(home, place, "init", "--force", "--no-sign").exit_code == 0
    assert not denied(home, place)
    local(home, key, "evil")
    assert denied(home, place), place


def test_local_servers_in_a_worktree(env, tmp_path):
    home, repo = env
    git(repo, "worktree", "add", "-q", str(tmp_path / "wt"))
    check_place(home, tmp_path / "wt", repo)


def test_local_servers_in_an_approved_package(env):
    home, repo = env
    write(repo / "packages/api/rigseal.lock", {"lockfileVersion": 0, "items": {}})
    check_place(home, repo / "packages/api", repo)


@pytest.mark.parametrize("bare", ["b.git", "hub/.bare"])
def test_local_servers_in_a_worktree_of_a_bare_repo(env, tmp_path, bare):
    home, repo = env
    git(tmp_path, "clone", "-q", "--bare", str(repo), str(tmp_path / bare))
    git(tmp_path / bare, "worktree", "add", "-q", str(tmp_path / "wt"))
    check_place(home, tmp_path / "wt", tmp_path / bare)


def test_an_older_entry_under_the_worktrees_own_path_still_counts(env, tmp_path):
    home, repo = env
    git(repo, "worktree", "add", "-q", str(tmp_path / "wt"))
    check_place(home, tmp_path / "wt", tmp_path / "wt")


# --- git ignored files ------------------------------------------------------------


@pytest.fixture
def skill(env):
    home, repo = env
    write(repo / ".gitignore", "__pycache__/\n")
    write(repo / ".claude/skills/pdf/SKILL.md", "x")
    write(repo / ".claude/skills/pdf/scripts/x.py", "x")
    cli(home, repo, "init", "--no-sign")
    write(repo / ".claude/skills/pdf/scripts/__pycache__/x.pyc", "x")
    return home, repo


def test_git_is_asked_also_in_a_repo_somebody_else_owns(skill, monkeypatch):
    """In a container the mounted repo belongs to another user, and git refuses it unless told otherwise."""
    home, repo = skill
    calls, real = [], subprocess.run
    monkeypatch.setattr(gitignore.subprocess, "run", lambda cmd, **k: calls.append(cmd) or real(cmd, **k))
    assert cli(home, repo, "check", "--repo").exit_code == 0
    asked = [cmd for cmd in calls if "--ignored" in cmd]
    assert asked and all("safe.directory=*" in cmd for cmd in asked)


def test_without_git_it_says_why_ignored_files_count(skill, monkeypatch):
    home, repo = skill
    monkeypatch.setattr(cli_module.shutil, "which", lambda name: None if name == "git" else f"/bin/{name}")
    monkeypatch.setattr(gitignore, "_git", lambda *a, **k: set())
    for command in ("check", "diff", "approve"):
        assert "git was not found" in " ".join(cli(home, repo, command, *(["--no-sign"] if command == "approve" else [])).output.split()), command


def test_a_deleted_skill_is_gone_although_its_cache_stayed(skill):
    home, repo = skill
    shutil.rmtree(repo / ".claude/skills/pdf/scripts/__pycache__")
    write(repo / ".claude/skills/pdf/scripts/__pycache__/x.pyc", "x")
    (repo / ".claude/skills/pdf/SKILL.md").unlink()
    (repo / ".claude/skills/pdf/scripts/x.py").unlink()
    assert {c["status"] for c in json.loads(cli(home, repo, "diff", "--json").stdout)} == {"removed"}


# --- a repo that can't be written -------------------------------------------------


def test_setup_in_a_read_only_repo_still_writes_the_machine_lock(env, monkeypatch):
    home, repo = env
    write(repo / ".mcp.json", server("node"))
    from rigseal import lock as lk

    real = lk.Lock.write

    def refuse(self, sign=None):
        if self.path.name == lk.REPO_LOCK_NAME:
            raise lk.CollectError(f"cannot write {self.path}: read-only")
        return real(self, sign)

    monkeypatch.setattr(lk.Lock, "write", refuse)
    r = cli(home, repo, "setup", "--no-sign")
    assert r.exit_code == 2 and "read-only" in r.output and (home / ".rigseal/machine.lock").exists()


def test_a_signed_setup_in_a_read_only_repo_leaves_a_machine_lock_that_counts(env, tmp_path, monkeypatch):
    if not shutil.which("ssh-keygen"):
        pytest.skip("needs ssh-keygen")
    home, repo = env
    write(repo / ".mcp.json", server("node"))
    write(tmp_path / "gitconfig", "[user]\n\temail = me@example.com\n")
    monkeypatch.setenv("GIT_CONFIG_GLOBAL", str(tmp_path / "gitconfig"))
    key = tmp_path / "id"
    subprocess.run(["ssh-keygen", "-q", "-t", "ed25519", "-N", "", "-f", str(key)], check=True)
    from rigseal import lock as lk

    real = lk.Lock.write

    def refuse(self, sign=None):
        if self.path.name == lk.REPO_LOCK_NAME:
            raise lk.CollectError(f"cannot write {self.path}: read-only")
        return real(self, sign)

    monkeypatch.setattr(lk.Lock, "write", refuse)
    assert cli(home, repo, "setup", "--key", str(key)).exit_code == 2
    (tmp_path / "other").mkdir()
    r = cli(home, tmp_path / "other", "check")
    assert r.exit_code == 0, r.output


def test_a_skill_whose_folder_stayed_empty_is_gone(env):
    """Git keeps no empty folders: an entry without files would fail in every clone."""
    home, repo = env
    write(repo / ".claude/skills/n/SKILL.md", "x")
    cli(home, repo, "init", "--no-sign")
    (repo / ".claude/skills/n/SKILL.md").unlink()
    assert {c["status"] for c in json.loads(cli(home, repo, "diff", "--json").stdout)} == {"removed"}
    cli(home, repo, "approve", "-y", "--no-sign")
    assert "skill/n" not in (repo / "rigseal.lock").read_text()


def test_an_ignored_skill_in_lower_case_is_kept(env):
    home, repo = env
    write(repo / ".gitignore", ".claude/skills/mine/\n")
    write(repo / ".claude/skills/mine/skill.md", "x")
    cli(home, repo, "init", "--no-sign")
    assert "claude-code/local/skill/mine" in (home / ".rigseal/machine.lock").read_text()


# --- Claude Code's local settings: the main checkout's count everywhere, a folder's own on top ---


def allow(folder: Path, what: str) -> None:
    write(folder / ".claude/settings.local.json", {"permissions": {"allow": [what]}})


@pytest.fixture
def worktree(env, tmp_path):
    home, repo = env
    git(repo, "worktree", "add", "-q", str(tmp_path / "wt"))
    return home, repo, tmp_path / "wt"


def test_the_main_checkouts_local_settings_count_in_a_worktree(worktree):
    home, repo, wt = worktree
    allow(repo, "Bash(ls)")
    assert cli(home, repo, "init", "--no-sign").exit_code == 0
    cli(home, wt, "approve", "-y", "--no-sign")
    assert cli(home, wt, "check").exit_code == 0 and cli(home, repo, "check").exit_code == 0
    allow(repo, "Bash(*)")
    assert cli(home, wt, "check").exit_code == 1 and cli(home, repo, "check").exit_code == 1
    cli(home, wt, "approve", "-y", "--no-sign")
    assert cli(home, wt, "check").exit_code == 0 and cli(home, repo, "check").exit_code == 0


def test_a_worktrees_own_local_settings_count_too(worktree):
    home, repo, wt = worktree
    allow(repo, "Bash(ls)")
    allow(wt, "Bash(ls)")  # a copy adds nothing
    cli(home, repo, "init", "--no-sign")
    cli(home, wt, "approve", "-y", "--no-sign")
    assert cli(home, wt, "check").exit_code == 0 and cli(home, repo, "check").exit_code == 0
    allow(wt, "Bash(*)")
    assert cli(home, wt, "check").exit_code == 1


def test_the_repos_local_settings_count_in_an_approved_package(env):
    home, repo = env
    package = repo / "packages/api"
    write(package / "rigseal.lock", {"lockfileVersion": 0, "items": {}})
    allow(repo, "Bash(ls)")
    cli(home, package, "init", "--force", "--no-sign")
    assert cli(home, package, "check").exit_code == 0
    allow(repo, "Bash(*)")
    assert cli(home, package, "check").exit_code == 1
