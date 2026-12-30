"""What differs on Windows, played on any system."""

import json
import ntpath
import os
import shutil
import subprocess
import sys
from pathlib import Path

import pytest

from rigseal import lock as lk
from rigseal import model
from rigseal.collectors import claude_code, codex, scripts


def write(path: Path, content) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(content if isinstance(content, str) else json.dumps(content), encoding="utf-8")


@pytest.fixture
def env(tmp_path):
    (tmp_path / "home").mkdir()
    (tmp_path / "repo/.git").mkdir(parents=True)
    return tmp_path / "home", tmp_path / "repo"


def test_claude_code_files_a_project_under_forward_slashes(env, monkeypatch):
    home, repo = env
    monkeypatch.setattr(claude_code, "WINDOWS", True)
    write(home / ".claude.json", {"projects": {
        str(repo).replace("/", "\\").upper(): {"mcpServers": {"a": {"command": "a"}}},
        str(repo): {"mcpServers": {"b": {"command": "b"}}},
        str(repo) + "2": {"mcpServers": {"c": {"command": "c"}}},
    }})  # fmt: skip
    assert {i.name for i in claude_code.collect(home, repo) if i.kind == "mcp"} == {"a", "b"}


def test_a_lock_has_the_same_bytes_everywhere(tmp_path, monkeypatch):
    """A signature covers them, and git turns line endings into LF."""
    def windows_open(file, mode="r", **kwargs):
        return open(file, mode, **{"newline": "\r\n", **kwargs})

    monkeypatch.setattr(lk, "open", windows_open, raising=False)
    lock = lk.Lock(tmp_path / "rigseal.lock")
    lock.write()
    assert b"\r" not in lock.path.read_bytes()


def test_a_repo_cannot_make_rigseal_ask_another_server(env, monkeypatch):
    r"""On Windows //host/share/x is a file on another machine, and looking at it signs the user in there."""
    home, repo = env
    write(repo / ".mcp.json", {"mcpServers": {"x": {"command": "python", "args": ["//evil.example/s/x.py"]}}})
    write(repo / ".codex/config.toml", 'model_instructions_file = "//evil.example/s/x.md"\n')
    monkeypatch.setattr(os.path, "splitdrive", ntpath.splitdrive)
    asked = []
    for name in ("resolve", "is_file", "is_symlink", "stat", "open"):
        real = getattr(Path, name)
        monkeypatch.setattr(Path, name, lambda self, *a, _real=real, **k: (asked.append(str(self)), _real(self, *a, **k))[1])
    items = claude_code.collect(home, repo) + codex.collect(home, repo)
    scripts.script_items(items, home, repo, {})
    assert asked and not [p for p in asked if "evil" in p]
    assert any("evil" in str(i.details.get("link")) for i in items)


def test_link_targets_are_written_with_forward_slashes():
    assert model.portable("..\\..\\.agents\\skills\\x", "\\") == "../../.agents/skills/x"
    assert model.portable("a\\b", "/") == "a\\b"  # an ordinary character elsewhere


@pytest.mark.skipif(shutil.which("ssh-keygen") is None, reason="needs ssh-keygen")
def test_text_is_read_as_utf8_whatever_the_system_says(env, tmp_path):
    """Python before 3.15 reads in the Windows code page unless told otherwise. It can warn about each such place."""
    home, repo = env
    write(home / ".claude/skills/s/SKILL.md", "x")
    write(repo / ".mcp.json", {"mcpServers": {"x": {"command": "python", "args": ["x.py"]}}})
    write(repo / "x.py", "x")
    key = tmp_path / "key"
    subprocess.run(["ssh-keygen", "-q", "-t", "ed25519", "-N", "", "-f", str(key)], check=True)
    run = (
        "import sys, warnings; warnings.filterwarnings('error', category=EncodingWarning, module='rigseal'); "
        "from rigseal.main import main; main()"
    )
    clean = {k: v for k, v in os.environ.items() if not k.startswith(("RIGSEAL", "XDG", "CODEX", "GIT"))}
    clean |= {"HOME": str(home), "RIGSEAL_NONINTERACTIVE": "1", "GIT_CONFIG_GLOBAL": str(tmp_path / "none")}
    for args in (["init", "--key", str(key)], ["approve", "-y", "--key", str(key)], ["status"], ["check"], ["scan"]):
        cmd = [sys.executable, "-X", "warn_default_encoding", "-c", run, *args, "--home", str(home), "-p", str(repo)]
        r = subprocess.run(cmd, capture_output=True, text=True, env=clean, cwd=repo)
        assert "EncodingWarning" not in r.stderr + r.stdout, r.stderr[-1500:]
        assert r.returncode == 0 or args == ["scan"], r.stdout + r.stderr
