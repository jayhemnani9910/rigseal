"""What action.yml does with a pull request's text and with several locks in one repo: its own shell steps, with a stand-in for rigseal and gh."""

import json
import os
import re
import subprocess
from pathlib import Path

import pytest

ACTION = (Path(__file__).parent.parent / "action.yml").read_text()
pytestmark = pytest.mark.skipif(os.name == "nt", reason="the action's steps are bash")


def script(marker: str) -> str:
    """The `run: |` block that has `marker` in it."""
    blocks = re.findall(r"^      run: \|\n((?:        .*\n|\n)+)", ACTION, re.M)
    [block] = [b for b in blocks if marker in b]
    return re.sub(r"^        ", "", block, flags=re.M)


def program(path: Path, text: str) -> Path:
    path.parent.mkdir(exist_ok=True)
    path.write_text("#!/bin/bash\n" + text)
    path.chmod(0o755)
    return path


def run(tmp_path: Path, code: str, **env: str) -> str:
    base = {"PATH": f"{tmp_path}/bin:{os.environ['PATH']}", "HOME": str(tmp_path), "RUNNER_TEMP": str(tmp_path), "GITHUB_OUTPUT": str(tmp_path / "out")}
    r = subprocess.run(["bash", "-e", "-o", "pipefail", "-c", code], cwd=tmp_path, env=base | env, capture_output=True, text=True, check=True)
    return r.stdout + r.stderr


def test_names_from_a_pull_request_are_no_commands_to_github(tmp_path):
    fake = program(tmp_path / "bin/rigseal", 'echo "::error::from stderr" >&2; echo "    ::add-mask::x"; echo "##[error]y"; exit 1\n')
    lines = run(tmp_path, script("args=(check --repo"), RIGSEAL=str(fake)).splitlines()
    stop = next(n for n, line in enumerate(lines) if line.startswith("::stop-commands::"))
    token = lines[stop].removeprefix("::stop-commands::")
    end = lines.index(f"::{token}::")
    shown = [n for n, line in enumerate(lines) if "error" in line or "add-mask" in line]
    assert len(token) > 20 and shown and all(stop < n < end for n in shown)
    assert (tmp_path / "out").read_text() == "exit-code=1\n"
    assert token not in run(tmp_path, script("args=(check --repo"), RIGSEAL=str(fake))  # a new one each time


@pytest.mark.parametrize(("folder", "marker"), [(".", "<!-- rigseal -->"), ("./", "<!-- rigseal -->"), ("packages/api", "<!-- rigseal: packages/api -->"), ("./packages/api/", "<!-- rigseal: packages/api -->")])
def test_each_lock_has_a_comment_of_its_own(tmp_path, folder, marker):
    program(tmp_path / "bin/gh", 'printf "%s\\n" "$@" >> "$RUNNER_TEMP/gh.txt"\n')
    (tmp_path / "rigseal.txt").write_text("1 change(s)\n")
    run(tmp_path, script("post()"), CODE="1", PR="7", GITHUB_REPOSITORY="o/r", DIR=folder)
    body = (tmp_path / "rigseal-comment.md").read_text()
    assert body.startswith(marker + "\n") and ("packages/api" in body.split("\n")[1]) == ("packages" in folder)
    assert ("`rigseal approve -p packages/api`" in body and "`packages/api/rigseal.lock`" in body) == ("packages" in folder)
    assert ("`rigseal approve`" in body) == ("packages" not in folder)
    assert f"startswith({json.dumps(marker)})" in (tmp_path / "gh.txt").read_text()


def test_the_action_checks_the_folder_it_was_given(tmp_path):
    """A pull request that deletes a package's lock must not be checked against the lock at the repo's top."""
    fake = program(tmp_path / "bin/rigseal", 'echo "args: $*"\n')
    assert re.search(r"^args: check --repo -p \.$", run(tmp_path, script("args=(check --repo"), RIGSEAL=str(fake)), re.M)
