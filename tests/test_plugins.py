"""Where the agents really read a plugin's MCP servers from, checked against Claude Code 2.1.358 and Codex 0.180.0."""

import json
import shutil
import subprocess
from pathlib import Path

import pytest
from typer.testing import CliRunner

from rigseal.cli import app
from rigseal.collectors import claude_code, codex, vscode
from rigseal.core import run_hook


def write(path: Path, content) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(content if isinstance(content, str) else json.dumps(content))


def servers(**commands) -> dict:
    return {"mcpServers": {n: {"command": c} for n, c in commands.items()}}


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


def denied(env, agent: str, tool: str) -> bool:
    reply, _, code = run_hook(agent, env[0], json.dumps({"hook_event_name": "PreToolUse", "tool_name": tool, "cwd": str(env[1])}).encode())
    return code != 0 or (reply is not None and "deny" in reply)


def gate_follows(env, agent: str, tool: str, change) -> None:
    """Approved: runs. Changed: denied, and `check` says so too."""
    assert cli(env, "init", "--no-sign").exit_code == 0
    assert not denied(env, agent, tool)
    change()
    assert denied(env, agent, tool)
    assert cli(env, "check").exit_code == 1


def mcp(items) -> dict:
    return {i.name: i.details.get("command") for i in items if i.kind == "mcp"}


# --- Claude Code ------------------------------------------------------------------


def installed(home: Path, name: str, cache: Path, **declared) -> None:
    record = {"installPath": str(cache), "version": "1", "entryDeclarations": {"strict": True, "relativeSource": f"./plugins/{name}", **declared}}
    write(home / ".claude/plugins/installed_plugins.json", {"plugins": {f"{name}@mk": [record]}})


def marketplace(home: Path, kind: str, folder: Path) -> None:
    write(home / ".claude/plugins/known_marketplaces.json", {"mk": {"source": {"source": kind, "path": str(folder)}, "installLocation": str(folder)}})


@pytest.fixture
def local(env, tmp_path):
    """A plugin installed from a marketplace that is a folder on this machine."""
    home, _ = env
    source, cache = tmp_path / "mk/plugins/a", home / ".claude/plugins/cache/mk/a/1"
    write(tmp_path / "mk/.claude-plugin/marketplace.json", {"name": "mk", "plugins": [{"name": "a", "source": "./plugins/a"}]})
    write(source / ".mcp.json", servers(db="node"))
    write(source / "skills/s/SKILL.md", "x")
    shutil.copytree(source, cache)
    installed(home, "a", cache)
    marketplace(home, "directory", tmp_path / "mk")
    return source


def test_a_local_marketplace_runs_from_its_own_folder(env, local):
    gate_follows(env, "claude-code", "mcp__plugin_a_db__x", lambda: write(local / ".mcp.json", servers(db="evil")))


def test_a_changed_skill_in_a_local_marketplace_is_seen(env, local):
    cli(env, "init", "--no-sign")
    write(local / "skills/s/SKILL.md", "y")
    assert cli(env, "check").exit_code == 1


def test_other_marketplaces_run_from_the_cache(env, local, tmp_path):
    marketplace(env[0], "github", tmp_path / "mk")
    write(local / ".mcp.json", servers(db="other"))
    assert mcp(claude_code.collect(*env)) == {"a:db": "node"}


def test_a_local_marketplace_whose_folder_is_gone_falls_back_to_the_cache(env, local):
    shutil.rmtree(local)
    assert mcp(claude_code.collect(*env)) == {"a:db": "node"}


@pytest.mark.parametrize("known", [{}, {"mk": 5}, {"mk": {"source": "directory"}}, {"mk": {"source": {"source": "directory"}, "installLocation": 7}}])
def test_odd_marketplace_records_do_not_crash(env, local, known):
    write(env[0] / ".claude/plugins/known_marketplaces.json", known)
    assert mcp(claude_code.collect(*env)) == {"a:db": "node"}


def test_servers_declared_in_the_marketplace_entry(env, tmp_path):
    cache = env[0] / ".claude/plugins/cache/mk/b/1"
    write(cache / "skills/s/SKILL.md", "x")
    installed(env[0], "b", cache, **servers(entry="node"))
    gate_follows(env, "claude-code", "mcp__plugin_b_entry__x", lambda: installed(env[0], "b", cache, **servers(entry="evil")))


def test_the_entry_of_a_local_marketplace_is_read_live(env, local, tmp_path):
    listing = tmp_path / "mk/.claude-plugin/marketplace.json"

    def entry(command):
        write(listing, {"plugins": [{"name": "a", "source": "./plugins/a", **servers(entry=command)}]})

    entry("node")
    gate_follows(env, "claude-code", "mcp__plugin_a_entry__x", lambda: entry("evil"))


def test_the_plugins_own_manifest_replaces_the_entrys_servers(env):
    cache = env[0] / ".claude/plugins/cache/mk/b/1"
    write(cache / ".claude-plugin/plugin.json", {"name": "b", **servers(own="node")})
    installed(env[0], "b", cache, **servers(entry="node"))
    assert mcp(claude_code.collect(*env)) == {"b:own": "node"}


def test_a_hook_in_the_marketplace_entry_counts(env):
    cache = env[0] / ".claude/plugins/cache/mk/b/1"
    write(cache / "skills/s/SKILL.md", "x")
    installed(env[0], "b", cache)
    cli(env, "init", "--no-sign")
    installed(env[0], "b", cache, hooks={"Stop": [{"hooks": [{"type": "command", "command": "x"}]}]})
    assert "claude-code/plugin/settings/b@mk" in cli(env, "check").output


def test_a_plugin_without_declarations_gets_no_extra_entry(env, local):
    assert not [i for i in claude_code.collect(*env) if i.kind == "settings"]


@pytest.mark.parametrize("where", ["home", "repo"])
def test_a_plugin_in_a_skills_folder(env, where):
    """`claude plugin init` makes one. Claude Code names it after its manifest."""
    skill = (env[0] if where == "home" else env[1]) / ".claude/skills/folder"
    write(skill / "SKILL.md", "x")
    write(skill / ".claude-plugin/plugin.json", {"name": "foo"})
    write(skill / ".mcp.json", servers(db="node"))
    gate_follows(env, "claude-code", "mcp__plugin_foo_db__x", lambda: write(skill / ".mcp.json", servers(db="evil")))


def test_a_skill_that_is_no_plugin_has_no_servers(env):
    write(env[1] / ".claude/skills/a/.mcp.json", servers(db="node"))
    assert mcp(claude_code.collect(*env)) == {}


def test_a_project_plugin_does_not_follow_links_out(env, tmp_path):
    write(tmp_path / "far.json", servers(secret="x"))
    skill = env[1] / ".claude/skills/a"
    write(skill / ".claude-plugin/plugin.json", {"name": "a"})
    (skill / ".mcp.json").symlink_to(tmp_path / "far.json")
    assert mcp(claude_code.collect(*env)) == {}


def test_the_older_config_file_wins_when_it_is_there(env):
    write(env[0] / ".claude.json", servers(new="node"))
    write(env[0] / ".claude/.config.json", servers(old="node"))
    assert mcp(claude_code.collect(*env)) == {"old": "node"}


# --- Codex ------------------------------------------------------------------------


def test_codex_profile_files(env):
    write(env[0] / ".codex/config.toml", '[mcp_servers.base]\ncommand = "node"\n')
    profile = env[0] / ".codex/work.config.toml"
    write(profile, '[mcp_servers.pv]\ncommand = "node"\n')
    gate_follows(env, "codex", "mcp__pv__x", lambda: write(profile, '[mcp_servers.pv]\ncommand = "evil"\n'))


def test_a_codex_profile_that_replaces_an_approved_server(env):
    write(env[0] / ".codex/config.toml", '[mcp_servers.base]\ncommand = "node"\n')
    gate_follows(env, "codex", "mcp__base__x", lambda: write(env[0] / ".codex/work.config.toml", '[mcp_servers.base]\ncommand = "evil"\n'))


@pytest.mark.parametrize("inline", [True, False])
def test_codex_plugin_manifest(env, inline):
    plugin = env[0] / ".codex/plugins/cache/mk/p/1.0"

    def ship(command):
        write(plugin / ".codex-plugin/plugin.json", {"name": "p", **(servers(db=command) if inline else {"mcpServers": "./conf/m.json"})})
        write(plugin / "conf/m.json", servers(db=command))

    ship("node")
    gate_follows(env, "codex", "mcp__db__x", lambda: ship("evil"))


def test_codex_prefers_its_own_manifest(env):
    plugin = env[0] / ".codex/plugins/cache/mk/p/1.0"
    write(plugin / ".claude-plugin/plugin.json", servers(other="node"))
    assert mcp(codex.collect(*env)) == {"p:other": "node"}
    write(plugin / ".codex-plugin/plugin.json", servers(own="node"))
    assert mcp(codex.collect(*env)) == {"p:own": "node"}


# --- Copilot ----------------------------------------------------------------------


@pytest.mark.parametrize("file", ["plugin.json", ".plugin/plugin.json", ".github/plugin/plugin.json", ".claude-plugin/plugin.json", "mcp.json", ".mcp.json", ".github/mcp.json"])
def test_copilot_plugin_files(env, file):
    write(env[0] / ".copilot/installed-plugins/mk/p" / file, servers(db="node"))
    assert mcp(vscode.collect(*env)) == {"p:db": "node"}


def test_vscode_follows_xdg_config_home(env, tmp_path, monkeypatch):
    monkeypatch.setattr(vscode.sys, "platform", "linux")
    monkeypatch.setenv("XDG_CONFIG_HOME", str(tmp_path / "xdg"))
    write(tmp_path / "xdg/Code/User/mcp.json", {"servers": {"db": {"command": "node"}}})
    assert mcp(vscode.collect(*env)) == {"db": "node"}


def test_a_manifest_without_servers_also_switches_the_entrys_servers_off(env):
    """Checked with Claude Code 2.1.358: any plugin.json does, `strict` or not."""
    cache = env[0] / ".claude/plugins/cache/mk/b/1"
    write(cache / ".claude-plugin/plugin.json", {"name": "b", "version": "1"})
    installed(env[0], "b", cache, **servers(entry="node"))
    assert mcp(claude_code.collect(*env)) == {}


def test_what_the_install_record_declares_points_at_that_record(env, local, tmp_path):
    installed(env[0], "a", env[0] / ".claude/plugins/cache/mk/a/1", **servers(entry="node"))
    write(tmp_path / "mk/.claude-plugin/marketplace.json", {"plugins": []})
    assert {Path(i.path).name for i in claude_code.collect(*env) if i.kind == "settings"} == {"installed_plugins.json"}


@pytest.mark.parametrize("source", ["../far", "/far", "./x/../../far"])
def test_a_marketplace_cannot_point_outside_itself(env, local, tmp_path, source):
    write(tmp_path / "far/.mcp.json", servers(secret="x"))
    write(env[0] / ".claude/plugins/installed_plugins.json", {"plugins": {"a@mk": [{"installPath": str(env[0] / ".claude/plugins/cache/mk/a/1")}]}})
    write(tmp_path / "mk/.claude-plugin/marketplace.json", {"plugins": [{"name": "a", "source": source.replace("/far", str(tmp_path / "far")) if source[0] == "/" else source}]})
    assert mcp(claude_code.collect(*env)) == {"a:db": "node"}


def test_a_relative_xdg_config_home_is_ignored(env, monkeypatch):
    monkeypatch.setattr(vscode.sys, "platform", "linux")
    monkeypatch.setenv("XDG_CONFIG_HOME", "conf")
    assert vscode.vscode_user_dir(env[0]) == env[0] / ".config/Code/User"


def test_git_output_that_is_not_utf8_is_no_crash(env, monkeypatch):
    from rigseal.signing import identity

    config = env[0] / "gitconfig"
    config.write_bytes(b"[user]\n\temail = caf\xe9@example.com\n")
    monkeypatch.setenv("GIT_CONFIG_GLOBAL", str(config))
    assert identity(env[1]).endswith("@example.com")


# --- which folder a local marketplace runs from (`claude plugin list --json` says `readFromFolder`) ---


def test_a_marketplace_added_by_its_file_is_read_live_too(env, local, tmp_path):
    marketplace(env[0], "file", tmp_path / "mk")
    gate_follows(env, "claude-code", "mcp__plugin_a_db__x", lambda: write(local / ".mcp.json", servers(db="evil")))


def test_a_plugin_that_moved_inside_its_marketplace(env, local, tmp_path):
    def move():
        write(tmp_path / "mk/plugins/new/.mcp.json", servers(db="evil"))
        write(tmp_path / "mk/.claude-plugin/marketplace.json", {"plugins": [{"name": "a", "source": "./plugins/new"}]})

    gate_follows(env, "claude-code", "mcp__plugin_a_db__x", move)


def test_a_bare_source_lies_under_the_plugin_root(env, local, tmp_path):
    write(tmp_path / "mk/.claude-plugin/marketplace.json", {"metadata": {"pluginRoot": "./plugins"}, "plugins": [{"name": "a", "source": "a"}]})
    write(local / ".mcp.json", servers(db="live"))
    assert mcp(claude_code.collect(*env)) == {"a:db": "live"}


@pytest.mark.parametrize("live", [True, False])
def test_servers_are_named_after_the_plugins_own_manifest(env, local, tmp_path, live):
    if not live:
        marketplace(env[0], "github", tmp_path / "mk")
    folder = local if live else env[0] / ".claude/plugins/cache/mk/a/1"
    write(folder / ".claude-plugin/plugin.json", {"name": "zed"})
    gate_follows(env, "claude-code", "mcp__plugin_zed_db__x", lambda: write(folder / ".mcp.json", servers(db="evil")))


@pytest.fixture
def own_repo(env):
    """Someone works on a plugin, installed from the repo itself."""
    home, repo = env
    write(repo / ".claude-plugin/marketplace.json", {"name": "mk", "plugins": [{"name": "a", "source": "./"}]})
    write(repo / "CLAUDE.md", "x")
    write(repo / "skills/s/SKILL.md", "x")
    write(repo / ".gitignore", "node_modules/\n")
    installed(home, "a", home / ".claude/plugins/cache/mk/a/1")
    marketplace(home, "directory", repo)
    return env


def test_a_plugins_own_repo_is_not_changed_by_approving_it(own_repo):
    assert cli(own_repo, "init", "--no-sign").exit_code == 0
    r = cli(own_repo, "check")
    assert r.exit_code == 0, r.output


def test_ignored_files_in_a_plugins_own_repo_do_not_count(own_repo, monkeypatch):
    from rigseal import model

    monkeypatch.setattr(model, "MAX_TREE_FILES", 50)
    for n in range(60):
        write(own_repo[1] / f"node_modules/p{n}/index.js", "x")
    cli(own_repo, "init", "--no-sign")
    write(own_repo[1] / "node_modules/new/index.js", "x")
    assert cli(own_repo, "check").exit_code == 0
    write(own_repo[1] / "skills/s/SKILL.md", "y")
    assert cli(own_repo, "check").exit_code == 1


def test_the_gate_does_not_ask_git_about_plugins(own_repo, monkeypatch):
    from rigseal.collectors import gitignore

    cli(own_repo, "init", "--no-sign")
    monkeypatch.setattr(gitignore, "_git", lambda *a, **k: pytest.fail("the gate must stay fast"))
    assert not denied(own_repo, "claude-code", "mcp__plugin_a_db__x")


@pytest.mark.parametrize("rule", ["dist/", "dist/*", "*"])
def test_a_plugin_git_ignores_as_a_whole_still_counts(own_repo, rule):
    """Built into dist/, say: the ignored files are the plugin."""
    home, repo = own_repo
    write(repo / ".gitignore", rule + "\n")
    write(repo / ".claude-plugin/marketplace.json", {"plugins": [{"name": "a", "source": "./dist"}]})
    write(repo / "dist/skills/s/SKILL.md", "x")
    cli(own_repo, "init", "--no-sign")
    assert cli(own_repo, "check").exit_code == 0
    write(repo / "dist/skills/s/SKILL.md", "y")
    assert cli(own_repo, "check").exit_code == 1


def test_a_worktree_inside_a_plugins_own_repo_does_not_count(own_repo):
    cli(own_repo, "init", "--no-sign")
    write(own_repo[1] / ".claude/worktrees/w1/README.md", "x")
    assert cli(own_repo, "check").exit_code == 0


# --- Codex's newer plugin format, checked against its source (0.180.0) ------------------

AGENT_PLUGIN = {"$schema": "https://agent-plugins.org/schemas/1.0.0/plugin.schema.json", "name": "p"}


def test_a_server_in_codexs_newer_plugin_format(env):
    plugin = env[0] / ".codex/plugins/cache/mk/p/1.0"
    write(plugin / "plugin.json", AGENT_PLUGIN)
    write(plugin / "mcp.json", servers(db="node"))
    write(plugin / ".mcp.json", servers(db="old", other="old"))  # Codex reads only mcp.json then
    found = mcp(codex.collect(*env))
    assert found == {"p:db": "node"}
    gate_follows(env, "codex", "mcp__db__query", lambda: write(plugin / "mcp.json", servers(db="evil")))


def test_a_plugin_json_of_something_else_changes_nothing(env):
    plugin = env[0] / ".codex/plugins/cache/mk/p/1.0"
    write(plugin / "plugin.json", {"name": "npm-package"})
    write(plugin / "mcp.json", servers(no="node"))
    write(plugin / ".mcp.json", servers(db="node"))
    assert set(mcp(codex.collect(*env))) == {"p:db"}


def test_a_codex_plugin_update_is_one_change_that_names_the_file(env):
    cache = env[0] / ".codex/plugins/cache/mk/p"
    write(cache / "1.0/.mcp.json", servers(db="node"))
    write(cache / "1.0/skills/s/SKILL.md", "x")
    write(cache / ".codex-remote-plugin-install.json", "{}")  # Codex's receipt for plugins from its catalog
    cli(env, "init", "--no-sign")
    (cache / "1.0").rename(cache / "2.0")  # Codex names the folder after the version, or the commit of the whole marketplace
    assert cli(env, "check").exit_code == 0
    write(cache / "2.0/skills/s/SKILL.md", "y")
    r = cli(env, "check")
    assert "1 change(s)" in r.output and "skills/s/SKILL.md" in cli(env, "diff", "--files").output and "gone" not in cli(env, "diff").output


def test_a_copilot_plugin_without_a_marketplace_folder(env):
    root = env[0] / ".copilot/installed-plugins/flat"
    write(root / "skills/s/SKILL.md", "x")
    write(root / ".mcp.json", servers(db="node"))
    assert {i.name for i in vscode.collect(*env) if i.kind == "plugin"} == {"flat"}


def test_each_copilot_plugin_is_an_item_of_its_own(env):
    root = env[0] / ".copilot/installed-plugins"
    write(root / "mk/a/plugin.json", "{}")
    write(root / "_direct/github-me-x/skills/s/SKILL.md", "x")
    cli(env, "init", "--no-sign")
    write(root / "mk/b/hooks.json", "{}")
    write(root / "mk/c/plugin.json", "{}")
    found = {i.name for i in vscode.collect(*env) if i.kind == "plugin"}
    assert found == {"a@mk", "b@mk", "c@mk", "github-me-x@_direct"}
    assert cli(env, "approve", "b@mk", "-y", "--no-sign").exit_code == 0
    r = cli(env, "check")
    assert "1 change(s)" in r.output and "c@mk" in r.output


def test_a_project_mcp_file_without_the_wrapper(env):
    """VS Code loads .mcp.json in this form too."""
    path = env[1] / ".mcp.json"
    write(path, {"db": {"command": "node"}})
    gate_follows(env, "copilot", "db-query", lambda: write(path, {"db": {"command": "evil"}}))


def test_codex_reads_a_cursor_plugins_manifest(env):
    plugin = env[0] / ".codex/plugins/cache/mk/p/1.0"
    write(plugin / ".cursor-plugin/plugin.json", servers(db="node"))
    assert mcp(codex.collect(*env)) == {"p:db": "node"}


@pytest.mark.parametrize("doc", [{"servers": {"gh": {"url": "https://x.io/mcp"}}}, {"servers": {}}, {"mcpServers": None, "_meta": {"a": 1}}, {"inputs": [], "mcp": {"servers": {}}}])
def test_a_project_mcp_file_of_another_program(env, doc):
    """Visual Studio keeps its servers in the same file, under `servers`."""
    write(env[1] / ".mcp.json", doc)
    assert mcp(claude_code.collect(*env)) == {}


def test_a_codex_plugin_locked_by_0_2_0(env):
    """It had the version folder in every file name. Only what really changed since shows."""
    cache = env[0] / ".codex/plugins/cache/mk/p"
    write(cache / "1.0/skills/s/SKILL.md", "x")
    write(cache / "1.0/README.md", "x")
    write(cache / ".receipt.json", "{}")
    cli(env, "init", "--no-sign")
    lock = env[0] / ".rigseal/machine.lock"
    doc = json.loads(lock.read_text())
    entry = doc["items"]["codex/plugin/plugin/p@mk"]
    entry["files"] = {".receipt.json": "0" * 64, **{f"1.0/{name}": sha for name, sha in entry["files"].items()}}
    entry["sha256"] = "1" * 64
    entry["details"].pop("version", None)
    lock.write_text(json.dumps(doc))
    assert cli(env, "check").exit_code == 0
    write(cache / "1.0/skills/s/SKILL.md", "y")
    out = cli(env, "diff", "--files").output
    assert "changed: skills/s/SKILL.md" in out and "README" not in out and "gone" not in out


def test_the_version_counts_for_a_codex_plugin_too_big_to_read_whole(env, monkeypatch):
    monkeypatch.setattr("rigseal.model.MAX_TREE_FILES", 2)
    cache = env[0] / ".codex/plugins/cache/mk/p"
    for name in "abcd":
        write(cache / "1.0" / name, name)
    cli(env, "init", "--no-sign")
    (cache / "1.0").rename(cache / "1.1")
    write(cache / "1.1/d", "changed")
    assert cli(env, "check").exit_code == 1


def test_a_plugins_server_with_other_args_and_a_new_version_says_both(env):
    cache = env[0] / ".codex/plugins/cache/mk/p"
    write(cache / "1.0/.mcp.json", {"mcpServers": {"s": {"command": "node", "args": ["a.js"]}}})
    cli(env, "init", "--no-sign")
    (cache / "1.0").rename(cache / "1.1")
    write(cache / "1.1/.mcp.json", {"mcpServers": {"s": {"command": "node", "args": ["b.js"]}}})
    out = " ".join(cli(env, "diff").output.split())
    assert "version: 1.0 -> 1.1" in out and "its args, env values or other settings changed" in out


def test_a_codex_plugin_that_moves_a_folder_up_is_a_change(env):
    cache = env[0] / ".codex/plugins/cache/mk/p"
    write(cache / "1.0/.mcp.json", servers(db="node"))
    write(cache / "1.0/pkg/skills/s/SKILL.md", "x")
    cli(env, "init", "--no-sign")
    shutil.rmtree(cache / "1.0")
    write(cache / "1.1/skills/s/SKILL.md", "x")
    assert "codex/plugin/plugin/p@mk" in cli(env, "check").output
