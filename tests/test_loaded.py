"""Skills, rules, commands and instruction files in the places the agents load them from."""

import json
import shutil
import subprocess
from pathlib import Path

import pytest
from typer.testing import CliRunner

from rigseal.cli import app
from rigseal.collectors import claude_code, codex, gemini
from rigseal.rules import scan


def write(path: Path, content) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(content if isinstance(content, str) else json.dumps(content))


@pytest.fixture
def env(tmp_path, monkeypatch):
    monkeypatch.setenv("RIGSEAL_NONINTERACTIVE", "1")
    monkeypatch.setenv("GIT_CONFIG_GLOBAL", "/dev/null")
    home, repo = tmp_path / "home", tmp_path / "repo"
    home.mkdir()
    subprocess.run(["git", "init", "-q", str(repo)], check=True)
    return home, repo


def cli(env, *args):
    return CliRunner().invoke(app, [*args, "--home", str(env[0]), "-p", str(env[1])])


def seen(env, change) -> str:
    """The output of `check` after a change to an approved setup. It has to fail."""
    assert cli(env, "init", "--no-sign").exit_code == 0
    assert cli(env, "check").exit_code == 0
    change()
    r = cli(env, "check")
    assert r.exit_code == 1, r.output
    return " ".join(r.output.split())


def names(items, kind: str) -> set:
    return {(i.scope, i.name) for i in items if i.kind == kind}


# --- links ------------------------------------------------------------------------


@pytest.mark.parametrize("folder", ["rules", "commands", "agents"])
def test_a_linked_folder_of_rules(env, tmp_path, folder):
    write(tmp_path / "dotfiles/a.md", "x")
    (env[0] / ".claude" / folder).mkdir(parents=True)
    (env[0] / ".claude" / folder / "shared").symlink_to(tmp_path / "dotfiles")
    assert "shared/a" in seen(env, lambda: write(tmp_path / "dotfiles/a.md", "y"))


def test_a_project_link_inside_the_rules_that_leaves_the_repo_is_flagged(env, tmp_path):
    write(tmp_path / "far/a.md", "x")
    (env[1] / ".claude/rules").mkdir(parents=True)
    (env[1] / ".claude/rules/out").symlink_to(tmp_path / "far")
    items = claude_code.collect(*env)
    assert names(items, "rule") == {("project", "out")}
    assert ("R12", "high") in {(f.rule, f.severity) for f in scan(items)}


def test_links_that_go_in_circles_end(env):
    rules = env[0] / ".claude/rules"
    write(rules / "a.md", "x")
    for n in range(12):
        (rules / f"d{n}").mkdir()
        for m in range(12):
            (rules / f"d{n}/l{m}").symlink_to(rules / f"d{m}")
    assert ("user", "a") in names(claude_code.collect(*env), "rule")


@pytest.mark.parametrize("what", ["SKILL.md", "scripts"])
def test_a_link_inside_your_own_skill(env, tmp_path, what):
    skill, target = env[0] / ".agents/skills/s", tmp_path / "dotfiles" / what
    write(skill / "notes.md", "x")
    changed = target if what == "SKILL.md" else target / "run.sh"
    write(changed, "x")
    (skill / what).symlink_to(target)
    seen(env, lambda: write(changed, "y"))


def test_a_link_inside_a_project_skill(env, tmp_path):
    write(env[1] / "tools/run.sh", "x")
    write(env[1] / ".gitignore", "__pycache__/\n")
    write(env[1] / ".claude/skills/s/SKILL.md", "x")
    (env[1] / ".claude/skills/s/scripts").symlink_to("../../../tools")
    assert cli(env, "init", "--no-sign").exit_code == 0
    write(env[1] / "tools/__pycache__/a.pyc", "x")  # git ignores it, so a clone doesn't have it
    assert cli(env, "check").exit_code == 0
    write(env[1] / "tools/run.sh", "y")
    assert cli(env, "check").exit_code == 1


def test_a_link_out_of_the_project_is_not_read(env, tmp_path):
    write(tmp_path / "secret", "x")
    write(env[1] / ".claude/skills/s/SKILL.md", "x")
    (env[1] / ".claude/skills/s/far").symlink_to(tmp_path / "secret")
    before = [i.sha256 for i in claude_code.collect(*env)]
    write(tmp_path / "secret", "y")
    assert [i.sha256 for i in claude_code.collect(*env)] == before


# --- Claude Code ------------------------------------------------------------------


@pytest.mark.parametrize("where", [0, 1])
def test_saved_workflows(env, where):
    file = env[where] / ".claude/workflows/ship.js"
    write(file, "x")
    assert "workflow/ship" in seen(env, lambda: write(file, "y"))


def test_skills_in_the_packages_of_a_monorepo(env):
    skill = env[1] / "packages/api/.claude/skills/deploy/SKILL.md"
    write(skill, "x")
    write(env[1] / "node_modules/p/.claude/skills/n/SKILL.md", "x")
    write(env[1] / ".gitignore", "node_modules/\n")
    assert names(claude_code.collect(*env), "skill") == {("project", "packages/api/deploy")}
    assert "packages/api/deploy" in seen(env, lambda: write(skill, "y"))
    cli(env, "approve", "-y", "--no-sign")
    shutil.rmtree(env[1] / "packages")
    assert "removed" in cli(env, "check").output


@pytest.mark.parametrize("name", [".claude/AGENTS.md", ".claude/loop.md"])
def test_more_instruction_files(env, name):
    write(env[1] / name, "x")
    assert name in seen(env, lambda: write(env[1] / name, "y"))


HELPERS = ["fileSuggestion", "subagentStatusLine", "awsAuthRefresh", "gcpAuthRefresh", "otelHeadersHelper"]


@pytest.mark.parametrize("key", HELPERS)
def test_the_script_behind_a_helper_setting(env, key):
    script = env[1] / "tools/helper.sh"
    write(script, "x")
    command = "./tools/helper.sh"
    write(env[1] / ".claude/settings.json", {key: {"type": "command", "command": command} if key in HELPERS[:2] else command})
    assert ("R3", "high") in {(f.rule, f.severity) for f in scan(claude_code.collect(*env))}
    assert "tools/helper.sh" in seen(env, lambda: write(script, "y"))


def test_helper_settings_of_your_own_are_no_finding(env):
    write(env[0] / ".claude/settings.json", {"fileSuggestion": {"type": "command", "command": "x"}})
    assert scan(claude_code.collect(*env)) == []


# --- names given in a config file ---------------------------------------------------


def test_gemini_context_file_in_a_subfolder(env):
    write(env[1] / ".gemini/settings.json", {"context": {"fileName": ["docs/AI.md", "../far.md", "/etc/hostname"]}})
    write(env[1] / "docs/AI.md", "x")
    write(env[1].parent / "far.md", "x")
    assert names(gemini.collect(*env), "instructions") == {("project", "docs/AI.md")}


def test_gemini_discovery_command(env):
    write(env[1] / ".gemini/settings.json", {"tools": {"discoveryCommand": "./tools/list.sh"}})
    write(env[1] / "tools/list.sh", "x")
    assert "tools/list.sh" in seen(env, lambda: write(env[1] / "tools/list.sh", "y"))


def test_codex_instruction_files_named_in_the_config(env):
    write(env[1] / ".codex/config.toml", 'project_doc_fallback_filenames = ["TEAM_GUIDE.md", "../far.md"]\nmodel_instructions_file = "base.md"\n')
    write(env[1] / "TEAM_GUIDE.md", "x")
    write(env[1] / ".codex/base.md", "x")
    write(env[1].parent / "far.md", "x")
    assert names(codex.collect(*env), "instructions") == {("project", "TEAM_GUIDE.md"), ("project", "base.md")}


@pytest.mark.parametrize("agent", ["codex", "gemini"])
def test_a_name_from_your_own_config_stays_out_of_the_repos_lock(env, agent):
    """Teammates and CI don't have your config: for them the entry would be missing."""
    write(env[1] / "GUIDE.md", "x")
    write(env[1] / "CLAUDE.md", "x")
    if agent == "codex":
        write(env[0] / ".codex/config.toml", 'project_doc_fallback_filenames = ["GUIDE.md"]\n')
    else:
        write(env[0] / ".gemini/settings.json", {"context": {"fileName": "GUIDE.md"}})
    assert "GUIDE.md" in seen(env, lambda: write(env[1] / "GUIDE.md", "y"))
    assert "GUIDE.md" not in (env[1] / "rigseal.lock").read_text()
