# Reference

Everything the README leaves out.

## Commands

```sh
rigseal status              # summary: items, drift, findings, hooks (--all lists every item)
rigseal setup               # hooks + locks, in one step
rigseal setup --remove      # take the hooks out (locks are kept)
rigseal init                # only the locks: ~/.rigseal/machine.lock, and rigseal.lock in the repo
rigseal diff                # what changed since you approved (exit 2 if an agent's config can't be read)
rigseal approve [KEY...]    # show changes and ask, then accept them (all, or just these keys; `db` works when only one item has that name)
rigseal check               # exit 0 clean, 1 drift or bad signature, 2 error
rigseal check --repo --require-signature   # in CI: repo lock only, must be signed
```

Commands look at the repo around the folder you are in (the nearest `.git` or `rigseal.lock` above it), as the hooks do. `-p` picks another folder.

`rigseal scan` runs the rules on everything, approved or not, and exits 1 on any HIGH finding (`--fail-on medium|low|never` to change that). Low findings are hidden unless you pass `--all`. It reads what your agents load, so to look at a skill somebody shares, copy its folder to `.claude/skills/<name>/` in an empty folder and run `rigseal scan -p <that folder>`. `diff` and `check` show the same findings on items that were added or changed. For a server they show the program, package, host and names of env values, before and after; for a settings file, which top-level keys changed. Values are never shown. A changed plugin shows file counts and any new capabilities; `rigseal diff --files` lists its files.

## Watch and hooks

`rigseal watch` checks file stats every 0.5 s and prints drift as soon as it appears, and again when it is approved or reverted. Config in a place that had none shows up at the next full check, every 30 s (`--rescan`). A rewritten `.mcp.json` shows up in under a second.

`setup` writes the settings files it adds hooks to again as plain JSON with two spaces of indent; `setup --remove` takes the hooks out but doesn't bring the old layout back. Values, unknown keys and their order stay.

`rigseal hook claude-code`, `cursor`, `codex`, `gemini-cli` and `copilot` run as agent hooks. A drifted MCP server (added, changed or removed since approve) gets its tool calls denied, and so does every MCP call if that agent's own config or a lock can't be read. A lock that fails its signature approves nothing. Other drift is reported. Where a call that can't be checked is denied, Claude Code's plugin skills (`<plugin>:<skill>`) are too: a server's skill looks the same. Without a machine lock (`setup` never ran, or the lock was deleted), session start says rigseal is not set up and every MCP call is denied, with a message that points to `rigseal setup` and `rigseal setup --remove`.

The check before an MCP call reads config files only, so it takes a fraction of a second however large your skills and plugins are. After 20 seconds it gives up and denies the call; keep the hook's own timeout above that. Session start runs the full check. Hook input that can't be read is answered with exit code 2, which blocks (empty input is taken as you running it by hand). A machine lock folder that is relative or inside the project (through `RIGSEAL_DIR` or `HOME`) denies every MCP call before any lock is read: a repo can set env for hooks, and must not pick the lock it is checked against. `setup` refuses such a folder.

`rigseal setup` adds these for you, with the full path to `rigseal` when it isn't in a folder every program looks in (an app started from the macOS Dock doesn't see `~/.local/bin`; on Windows always the bare name). To add them by hand instead, for Claude Code, in `~/.claude/settings.json`:

```json
{
  "hooks": {
    "SessionStart": [{ "matcher": "startup|resume", "hooks": [{ "type": "command", "command": "rigseal hook claude-code", "timeout": 30 }] }],
    "PreToolUse": [{ "matcher": "mcp__.*|.*McpResource.*|^Skill$", "hooks": [{ "type": "command", "command": "rigseal hook claude-code", "timeout": 30, "onFailure": "block" }] }],
    "ConfigChange": [{ "matcher": "user_settings|project_settings|local_settings|skills", "hooks": [{ "type": "command", "command": "rigseal hook claude-code", "timeout": 30 }] }]
  }
}
```

- `SessionStart`: shows you the drift and tells the agent to treat changed items as untrusted. It can't block.
- `PreToolUse`: denies calls to a drifted MCP server, Claude's own tools that list or read its resources, and the skills it serves (`<server>:<skill>`). What you fetch from a server yourself, with `@server:resource` or one of its prompts as a slash command, is not checked. `.mcp.json` and `~/.claude.json` have no config-change event, so this is the gate. `onFailure: "block"` makes Claude Code deny the call when the hook crashes, times out or can't start. It needs Claude Code 2.1.295 or later; older versions let the call through. `rigseal setup` adds it to hooks installed before.
- `ConfigChange`: keeps a drifted settings or skill file out of the running session. Claude Code shows no message when it blocks; run `rigseal diff`.

Codex, in `~/.codex/hooks.json` (or `$CODEX_HOME/hooks.json`):

```json
{
  "hooks": {
    "SessionStart": [{ "matcher": "startup|resume", "hooks": [{ "type": "command", "command": "rigseal hook codex", "timeout": 30 }] }],
    "PreToolUse": [{ "matcher": "mcp__.*|.*mcp_resource.*", "hooks": [{ "type": "command", "command": "rigseal hook codex", "timeout": 30, "onFailure": "block" }] }]
  }
}
```

Codex skips a new or changed hook until you trust it: start Codex and run `/hooks`. Codex sends no server name, so rigseal reads it from the tool name. While a Codex server has drifted, a call goes through only if its tool name clearly belongs to a server rigseal knows and that is unchanged; Codex's own built-in servers are denied in that time too. `onFailure: "block"` makes Codex deny the call when the hook crashes or times out.

Cursor, in `~/.cursor/hooks.json`:

```json
{
  "version": 1,
  "hooks": {
    "sessionStart": [{ "command": "rigseal hook cursor" }],
    "beforeMCPExecution": [{ "command": "rigseal hook cursor", "failClosed": true }]
  }
}
```

Gemini CLI, in `~/.gemini/settings.json` (timeouts are in milliseconds here):

```json
{
  "hooks": {
    "SessionStart": [{ "hooks": [{ "type": "command", "command": "rigseal hook gemini-cli", "timeout": 30000 }] }],
    "BeforeTool": [{ "matcher": "mcp_", "hooks": [{ "type": "command", "command": "rigseal hook gemini-cli", "timeout": 30000 }] }]
  }
}
```

Gemini CLI has no fail-closed setting: a hook that times out lets the call through. Reading an MCP resource doesn't say which server it uses, so those reads are denied while any Gemini CLI server has drifted.

Copilot CLI and VS Code agent mode, in a file of their own, `~/.copilot/hooks/rigseal.json`:

```json
{
  "version": 1,
  "hooks": {
    "SessionStart": [{ "type": "command", "command": "rigseal hook copilot", "timeoutSec": 30 }],
    "PreToolUse": [{ "type": "command", "command": "rigseal hook copilot", "timeoutSec": 30, "matcher": ".*[-/].*|mcp_.*" }]
  }
}
```

It denies with exit code 2, which both understand. Copilot names a tool `<server>-<tool>`, so a changed server `a` also holds back an unchanged one named `a-b`. VS Code's older "Local" agent uses the name a server gives itself, so there every MCP call is denied while a server has changed. Neither has a fail-closed setting: a hook that times out lets the call through. In VS Code, `chat.useHooks` set to false turns hooks off, and `rigseal status` doesn't see that. This gate follows the documentation and VS Code's source; it was not tried in a live session.

**Moving or renaming a repo's folder** asks for its approval again: approvals are remembered per folder.

**One dotfiles repo on two machines:** `setup` writes the full path of `rigseal` into the hooks, which is wrong on a machine with another home folder: `status` then says the hook is out of date. Write `~/.local/bin/rigseal hook claude-code` there by hand (or where `which rigseal` says it is, starting with `~`); `setup` leaves that alone.

**Two accounts of one agent** (`CLAUDE_CONFIG_DIR`, `CODEX_HOME`, `GEMINI_CLI_HOME`, `COPILOT_HOME`): rigseal checks the one your shell points at, and `setup` and `setup --remove` only touch that one, so run them once per account. Give each account its own machine lock by setting `RIGSEAL_DIR` next to it, or approving one account makes the other's servers show as changed. The agent has to see these variables too, so set them where it starts, not only in one shell. A `~/.claude` shared between your laptop and a container needs `rigseal` at the same path in both.

`rigseal status` says so when a setting of yours turns an agent's hooks off (`disableAllHooks` in Claude Code and Copilot, `features.hooks` in Codex, `hooksConfig` in Gemini CLI). A repo that does it is flagged by R3.

Adding these by hand changes your settings, so approve once afterwards. After `setup --remove`, `rigseal check` shows the hooks as gone until you approve that too.

## Options

| Command | Options |
|---|---|
| all but `hook` | `-p`, `--project <dir>`: the project to look at (default: the repo you are in) |
| `status` | `--all` lists every item, `--json` |
| `scan` | `--fail-on high\|medium\|low\|never`, `--all` (low findings too), `--json`, `--sarif` |
| `diff` | `--repo` (only `rigseal.lock`), `--files` (every file of a changed plugin), `--json` |
| `check` | `--repo`, `--require-signature`, `--allowed-signers <file>`, `--json`, `--sarif` |
| `approve` | `--key <SSH key>`, `--no-sign`, `--allow-unsigned`, `-y`, `--yes` |
| `init` | `--force` (replaces existing locks), `--key`, `--no-sign`, `--allow-unsigned` |
| `setup` | `--key`, `--no-sign`, `-y`, `--yes`, `--remove` |
| `watch` | `--interval` and `--rescan`, in seconds |

In a sparse checkout, rigseal can't tell a deleted file from one that is only not on your disk. It says how many entries of `rigseal.lock` are missing, and keeps them. CI has the whole repo and sees the difference.

## Rules

| Rule | Severity | Flags |
|---|---|---|
| R1 | high | an MCP server added, removed or changed without approval |
| R2 | high | MCP server runs inline shell or interpreter code (`bash -c`, `python -c`), pipes a download into a shell, or runs from a temp folder. A script's own `-c` or `-e` is left alone when only plain switches come before the script |
| R3 | high | project settings that approve themselves: `enableAllProjectMcpServers`, `enabledMcpjsonServers`, `Bash(*)`, `bypassPermissions`, hooks, `apiKeyHelper`, `statusLine` and other settings that run a command (`subagentStatusLine`, `fileSuggestion`, `awsAuthRefresh`, `awsCredentialExport`, `gcpAuthRefresh`, `otelHeadersHelper`), `*_BASE_URL`/proxy env and a model provider's `*_API_URL`/`*_ENDPOINT` (`OTEL_EXPORTER_*_ENDPOINT` is medium), env that steers hooks (`RIGSEAL_*`, `PATH`, `PYTHONPATH`, `LD_PRELOAD`, `NODE_OPTIONS`, `HOME`, ...); Codex `approval_policy = never`, `danger-full-access`, `model_providers`, `notify`, hooks; Cursor hooks; Devin hooks; Copilot hooks; Gemini CLI hooks, `hooksConfig`, tool and server commands, `run_shell_command`, `trust` on its own servers; settings that turn all hooks off |
| R7 | high | "install this prerequisite first" next to a direct download (zip or 7z archive, binary, release asset, script behind a tunnel, paste site, shortener, public raw IP) |
| R8 | high | an encoded blob (base64, hex) plus something that decodes it |
| R9 | medium | a password-protected archive with the password in the text |
| R10 | high | reverse shell patterns (`/dev/tcp`, `nc -e`, `bash -i >&`, socket + `dup2`/`pty.spawn`) |
| R11 | high | code that touches keys, wallets or browser data and makes a network call |
| R12 | high/medium | a link that leaves the project (high); a skill, command or agent that ships a hidden folder, a binary or an archive, or a folder too big to hash fully (medium) |
| R13 | high | words mixing Latin letters with Cyrillic ones that look the same (look-alike spoofing) |
| R14 | high/medium | decodes code and runs it (high); pipes a download into a shell, `\| iex` included (medium, common in install docs) |
| R15 | high | hidden characters: Unicode tags anywhere; bidi and zero-width in instruction files and MCP config, except joiners inside emoji and Arabic or Indic words, and the zero-width space that keeps `#12`, `@name` or a code fence from being read as Markdown |
| R16 | medium | `npx`/`uvx`/`bunx`/`pnpm dlx` package without a pinned version |
| R18 | low/medium | skill, command or agent uses shell or network but `allowed-tools` doesn't declare it |

Each skill, command, agent, rule and plugin also gets a capability summary (shell, network, hosts in code, sensitive paths like `~/.ssh`, `allowed-tools`). It is locked, so `diff` shows lines like `+ host evil.io` or `+ shell`. Vendored folders (`node_modules`, `.venv`, `.git`) are hashed but not read for capabilities. Findings name the pattern that matched, never config values. Text is folded (NFKC + look-alike letters) before matching, so `curl` spelled with a Cyrillic `с` still matches.

Per-file results are cached in `~/.cache/rigseal/` by file hash, so only new or changed files are read again.

**How well do the rules work?** See [eval.md](eval.md): on MaliciousSkillBench's held-out test split, rules alone catch 2.7% of malicious skills at HIGH with no false alarm on its 545 benign ones. Rules are a helper; the lock is the product.

`rigseal.lock` holds project-level items and is meant to be committed. The machine lock holds your user-level setup and stays on your laptop. In a fresh clone with no `rigseal.lock`, every project MCP server, skill and hook shows up as new. With one, they show up as not approved on this machine until you run `rigseal approve` there once. The same goes for entries a pull adds or changes later, signed or not. What a teammate removed and approved is not listed: there is nothing left to load.

<a id="signing"></a>**Signing.** `init` and `approve` sign each lock with `ssh-keygen -Y sign` using `--key`, `$RIGSEAL_SIGNING_KEY`, or git's SSH `user.signingkey` when it names a key file (a key written into the config itself, as 1Password does, is not used: save its public half to a file and pass `--key <file>.pub`, and ssh-agent signs). `check` verifies against `.rigseal/allowed_signers` in the repo (or `~/.rigseal/allowed_signers` for the machine lock). The repo can edit its own list, so with `--allowed-signers` or `$RIGSEAL_ALLOWED_SIGNERS` the repo lock must pass that list too. `--require-signature` needs a list from outside the repo: one of those, `~/.rigseal/allowed_signers`, or git's `gpg.ssh.allowedSignersFile`. Without `--require-signature`, a signer who isn't in your `~/.rigseal/allowed_signers` is no error: you approve the lock once on your machine, as you would an unsigned one. The GitHub Action uses the base branch's list on a PR. `approve --key` without item names also signs locks that have no signature yet; approving single items or running `setup` leaves an unchanged repo lock unsigned, since a signature covers the whole file. The first signed `setup`, `init` or `approve` adds your own key to `~/.rigseal/allowed_signers` if that file doesn't exist. After signing, rigseal checks the result and warns if it would not pass, for example after you change your key. Your machine lock is always signed under an email that list has for your key, so a repo with another git email is fine.

<a id="windows-and-macos"></a>**Windows and macOS.** Both should work, but the tests run on Linux only, and nobody has tried rigseal on them for every agent. On a team with different systems:

- Git can check out the same file with other line endings, and then hashes and signatures differ. Put `* text=auto eol=lf` in `.gitattributes`, and clone again on Windows after adding it.
- Windows checks out links as plain files unless they are turned on (Developer Mode and `git config core.symlinks true`). A linked skill then shows as removed there: don't approve that, it would take the skill out of the team's lock.
- Spell names as the agents do: `AGENTS.md`, `CLAUDE.md`, `SKILL.md`. A Mac finds `agents.md` too, Linux and CI don't, so the lock never fits both.
- An accented file name made in the Finder can be stored in another form than git writes it. It then shows as one file gone and one new.

On a team, agree on one way: if one of you signs, `approve` signs the repo's lock too, and from then on only someone with a key can change that lock (`--allow-unsigned` takes the signature off again, for everyone). If you do sign, commit `rigseal.lock.sig` next to `rigseal.lock`, and a `.rigseal/allowed_signers` with every teammate's key. When a key is replaced or taken out, open pull requests signed with it fail: merge the main branch into them and approve again. Your own `~/.rigseal/allowed_signers` is for your own keys: once it exists, your machine lock has to be signed. The format is git's allowed-signers:

```
you@example.com namespaces="rigseal" ssh-ed25519 AAAA...
```

Somebody new, or with a new key: merge the line with the key first, then they can sign. Somebody leaves: take their line out, and if they were the last to sign, have someone else run `rigseal approve` and commit the lock and its `.sig` in the same pull request. Without that nothing in the lock counts any more.

Format details: [lockfile.md](lockfile.md).

rigseal only reads files. It never runs MCP servers, and it never prints secret values: env vars, args and headers are hashed, and only their key names are shown. Of a command it keeps the program name (for npx/uvx the package and version too), and of a URL the host, without any `user:password@` part. Names that come from a config or a repo are printed with control and invisible characters escaped.

`approve`, `init` and `setup` (also `--remove`) need a person at a terminal (set `RIGSEAL_NONINTERACTIVE=1` in CI). Without a key, `approve` leaves a signed `rigseal.lock` as it is: your approval is kept on your machine, and rigseal lists what someone who signs still has to approve and commit. Until then `check` still shows those items, and calls to a new or changed server stay denied. A signed lock can't be replaced by an unsigned one without `--allow-unsigned`, and once an `allowed_signers` file exists, `check` requires a valid signature. Read [threat-model.md](threat-model.md) for what this does and does not stop: the short version is that approvals are only as safe as a signing key the agent can't use.

In a project, symlinks that leave the repo are recorded but not followed (R12). A `.git` folder inside a skill or plugin is noted, not hashed. Folders stop hashing at 20,000 files or 500 MB, and configs over 10 MB or that aren't regular files are refused.

## What it reads

| Agent | Where |
|---|---|
| Claude Code | `~/.claude/` (or `$CLAUDE_CONFIG_DIR`, with `.claude.json` inside it): `settings.json`, `.claude/settings{,.local}.json` (the local one also from the repo's main checkout), `~/.claude.json`, or `~/.claude/.config.json` if you still have it (user MCP, and the project's local ones, also when it is a worktree or a package of the repo), `.mcp.json`, `skills/*/` (in a git repo also those in packages below the top, unless git ignores them: Claude Code doesn't load those), `commands/**/*.md`, `agents/**/*.md`, `rules/**/*.md`, `workflows/**/*.js`, `loop.md`, `~/.claude/plugins/installed_plugins.json` + install folders (for a marketplace on your own machine, the folder it lists, which Claude Code runs from; there, files git ignores don't count), what the marketplace entry declares, plugins in skill folders, synced plugins and skills (`plugins/synced/`, `skills/synced/`), MCP servers that plugins ship (`.mcp.json` at the plugin root, then `plugin.json` `mcpServers` as a path, a map or a list), `CLAUDE.md`, `CLAUDE.local.md`, `AGENTS.md`, also in `.claude/` |
| Codex | `~/.codex/config.toml` (or `$CODEX_HOME`), profiles (`~/.codex/<name>.config.toml`) and `.codex/config.toml`: settings, `mcp_servers`, hooks; `hooks.json` in both; `skills/*/` incl. `.system/`; `plugins/cache/<market>/<plugin>/` and the servers in each plugin's `.mcp.json` and manifest (only `mcp.json` in the newer Agent Plugins format); `rules/*.rules` in both; `AGENTS.md` (the project's own is listed once, under `claude-code`), and the files named in `project_doc_fallback_filenames` and `model_instructions_file` |
| Cursor | `~/.cursor/` and `.cursor/`: `mcp.json`, `hooks.json`, `skills/*/` (in a git repo also those in packages below the top), `rules/**/*.mdc`; `.cursorrules` |
| Gemini CLI | `~/.gemini/` (or `$GEMINI_CLI_HOME/.gemini/`) and `.gemini/`: `settings.json` (`mcpServers`, `mcp.serverCommand`, hooks), `skills/*/`, `commands/**/*.toml`, `agents/**/*.md`; `~/.gemini/policies/`; `GEMINI.md` and the files `context.fileName` names, in the project and in `~/.gemini/`; `~/.gemini/extensions/*/` with their servers, linked ones included; the system `settings.json` and `system-defaults.json` ([paths](https://github.com/google-gemini/gemini-cli/blob/v0.74.1/docs/reference/configuration.md)) |
| Devin (was Windsurf) | `~/.config/devin/` (`%APPDATA%\devin` on Windows) and `.devin/`: `mcp_config.json` (and `.local`), `config.json`, `hooks.v1.json`, `skills/*/`, `rules/`, `workflows/`, `AGENTS.md`; in the project `AGENT.md` and `AGENTS.local.md`; `~/.devin/rules/`; the old `~/.codeium/` and `~/.codeium/windsurf{,-next,-insiders}/`, `.windsurf/`, `.codeium/skills/`, `.windsurfrules`; the system folder (`/etc/devin`, `/etc/windsurf` on Linux). [Its docs](https://docs.devin.ai/cli/reference/configuration/read-config-from) list the other agents' files it also loads |
| Copilot CLI, VS Code | VS Code user `mcp.json` (every profile) + `prompts/` (Linux, macOS and Windows paths), `.vscode/mcp.json`; `.github/`: `mcp.json`, `hooks/*.json`, `copilot/settings{,.local}.json`, `copilot-instructions.md`, `instructions/`, `prompts/`, `skills/`, `agents/`; `~/.copilot/` (or `$COPILOT_HOME`): `mcp-config.json`, `settings.json`, `hooks/*.json`, `skills/`, `agents/`, `instructions/`, `copilot-instructions.md`, `installed-plugins/` and their servers; `.copilot/mcp-config.json`, `.copilot/skills/` |
| Shared | `~/.agents/skills/*/`, `.agents/skills/*/` (in a git repo also those in packages below the top) |

Scripts that a command names are tracked too: in MCP servers (`command`, `args`, `headersHelper`), hooks, `statusLine`, `apiKeyHelper` and Codex `notify`. A folder the command names (`cd x && ./y.sh`, `uv --directory x run y.py`) is looked in too, and so is a server's or hook's `cwd`. A shell line is only cut into pieces, not understood: every piece that names such a script counts, and an unknown variable in front of a path is taken for the folder the command starts in. A script that a project's config names by an absolute path or from your home folder, such as `/home/me/app/x.py` or `~/app/x.py`, goes in your machine lock: on any other machine that path names nothing. In your own config, a command with a project variable such as `$CLAUDE_PROJECT_DIR` is left out: it names another file in every project. A script is a file with a script suffix (`.py`, `.js`, `.sh`, ...) or a `#!` line, inside the project for the project's config, or inside your home folder for your own. Files git ignores, such as build output, are left out. That goes for a project's shared config: a script your own config names counts even when git ignores it. A changed script is reported by session start, `diff` and `check`; calls to its server are not denied.

**What git ignores is yours, not the team's:** a skill, command, rule, settings or instruction file in the project that git ignores goes in your machine lock, not in `rigseal.lock`, since a clone and CI don't have it. MCP servers are the exception: they are locked with the repo wherever their config is, so don't ignore a `.mcp.json` whose lock you share.

Skill folders are hashed file by file, dotfiles included. Symlinked skills are listed under each agent that loads them, with the link target shown. A link inside a skill counts with what it points at, one level deep; in a project only if it stays inside. JSON files with comments (VS Code, Copilot) are read too.

<a id="unknown-servers"></a>**MCP servers rigseal never saw.** Some servers are in no config file: claude.ai connectors, servers built into an agent, those given on the command line or added by an extension. When an agent calls one, the hook lets the call through and warns you, once a day per server. To deny them instead, create `~/.rigseal/settings.json` (in `$RIGSEAL_DIR` if you set it):

```json
{ "unknown_servers": ["claude.ai Gmail"] }
```

- A list allows the servers it names and denies every other one rigseal never saw. Adding a name there is how you approve such a server; the message of a denied call shows the name to use. Copilot only tells the tool's name, such as `mail-send`: list its start, `mail`. That allows every tool whose name starts with `mail-`.
- `"deny"` denies them all, `"warn"` is the default.
- Servers from config files don't belong in the list: `rigseal approve` covers those, and a changed one is denied whatever the list says.
- A file rigseal can't understand denies every MCP call, so a typo doesn't turn the setting off.
- It goes by name only: rigseal can't see what such a server runs, or whether it changed.
- Not covered: skills a server gives Claude Code (`<server>:<skill>`, a plugin's look the same) and tools that list or read resources without naming a server (Gemini CLI's). Capitals, `-` and `_` in a name make no difference, except for Copilot. VS Code's `mcp_...` tools carry a name the server chose itself, so there is no warning for them, nor for its pull request extension; with a list or `"deny"`, a tool whose name fits no known server is denied.

<a id="not-read-yet"></a>**Not read yet.** A change in any of these is not seen. Each one is a good first contribution:

- The config of a subfolder you open as the project, until you run `rigseal approve -p <folder>` once: it then has a lock of its own. In CI, add a second step with `working-directory: <folder>`, and if you sign, give the folder its own `.rigseal/allowed_signers`: the one at the top doesn't count there. From then on the config at the repo's top (`.mcp.json`, Codex's `config.toml`) is not checked when you work in that folder, though the agent may still load it.
- The package or compiled program behind an MCP server, and what a tracked script imports or calls.
- Claude Code: `.claude/launch.json`; in a git worktree without its own `.claude/skills` (or commands, agents), the main checkout's, which Claude Code then uses: run `rigseal check` there. Commands, agents, rules and workflows in subfolders, the script behind a hook declared inside a skill or agent file (the file itself is read), scheduled tasks and memory. `CLAUDE.md` in parent folders and subfolders and the files it imports with `@`, output styles, `.mcp.json` in parent folders, MCP servers declared inside agent files, packaged server bundles (`.mcpb`), managed (enterprise) settings, and the home folder when it is the project.
- Cursor: `permissions.json` and `sandbox.json`, `agents/`, `commands/`, plugins, rules in subfolders, a company's hooks (`/etc/cursor/hooks.json`, `~/.cursor/managed/`), team servers and those that extensions register. Its Terminal UI (docs.grok.com/build), which names tools and hooks differently: rigseal doesn't gate it.
- Codex: in a git worktree, project hooks: Codex takes them from the main checkout, so run `rigseal check` there (Codex also asks you to trust a changed hook). `AGENTS.override.md`, `/etc/codex/` (`%ProgramData%\OpenAI\Codex` on Windows), files named in `agents.<name>.config_file`, `prompts/`, `agents/`, `AGENTS.md` in subfolders.
- What an instruction file imports with `@path` (Claude Code, Gemini CLI, Copilot CLI), and `AGENTS.md` in subfolders, for every agent.
- The file an MCP server's `envFile` names (VS Code, Cursor): the server entry is locked, the variables in that file are not.
- Gemini CLI: `.gemini/settings.json` in a subfolder you start it from, `GEMINI.md` in subfolders, `.env` files, MCP servers declared inside agent files, system policies.
- Devin: custom subagents (`~/.config/devin/agents/`, `.devin/agents/`, `.agents/agents/`), `~/.config/devin/{rules,workflows,hooks.v1.json}`, `.devin/AGENTS.md`, servers and plugins from Devin Cloud, plugins linked with `devin plugins install --local`, Claude Code's `settings.local.json` and hooks in `~/.claude.json`, which Devin reads too, `.devin` folders in subfolders, and what it imports from Zed, opencode and Kiro. rigseal has no hook for Devin: its docs don't say how a hook learns which MCP server a call goes to.
- Servers and plugins given on the command line: `claude --mcp-config`, `codex -c mcp_servers...`, `copilot --additional-mcp-config` and the like. A hook isn't told about them, so one that takes an approved server's name gets through.
- Copilot CLI: skills in a folder you registered (`skillDirectories`, `COPILOT_SKILLS_DIRS`; the setting is locked, the skills are not) and instructions from `COPILOT_CUSTOM_INSTRUCTIONS_DIRS`; language servers (`lsp-config.json`, `.github/lsp.json`) and `extensions/`, which also start programs; plugins from a marketplace that is a folder on your machine (it runs them from there), and servers declared only in the marketplace entry.
- Copilot CLI, VS Code: `providers.json` and `permissions-config.json`, the `sandbox` part of VS Code's `mcp.json`, MCP servers in `settings.json` or from extensions, VS Code's own agent plugins (`~/.vscode/agent-plugins/`, `chat.pluginLocations`), Insiders, VSCodium and remote setups, MCP servers and hooks declared inside agent files, `.mcp.json` in subfolders, managed policy files.

## Develop

```sh
uv sync
uv run pytest
uv run --group eval python evals/fetch.py      # eval data into ~/.cache/rigseal-eval
uv run --group eval python evals/run.py --split train
uv run python evals/dogfood.py log      # one check, appended to ~/.rigseal/dogfood.jsonl (run daily)
uv run python evals/dogfood.py report   # drift events per week, and how many were plugin updates
```

claude.ai connectors (Gmail, Drive, ...) are configured on your account, not on disk, so rigseal can't see them: see [MCP servers rigseal never saw](#unknown-servers).
