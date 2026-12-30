# Changelog

## 0.3.0 (2026-12-30)

**Upgrade everyone on a team and the Action's tag together:** 0.2.0 doesn't know the new entries in `rigseal.lock`, reports them as changed and denies calls to npx/uvx servers in it. If you sign the lock, whoever signs goes first: they run `rigseal approve` and commit.

**Run `rigseal check` with 0.2.0 once more before you upgrade, and look at anything it shows.** This version reads more and names some items differently, so a change made just before the upgrade can look like part of it. For settings files it tells you whether they are as you approved them.

**Going back to 0.2.0:** run `rigseal setup --remove` with this version first, since 0.2.0 can't run or remove the Gemini CLI and Copilot hooks. Then run `setup` with 0.2.0, and `approve` once in each repo with a `rigseal.lock`.

- A `rigseal.lock` that comes with a clone or a pull no longer counts as approved by itself. The machine lock remembers which entries you accepted; new or changed ones are pending, and their MCP servers denied, until you run `rigseal approve`. A teammate's signature doesn't replace that. **After upgrading, run `rigseal approve` once in each repo that has a `rigseal.lock`.**
- Gemini CLI: rigseal reads its settings, MCP servers, extensions, skills, commands, agents, policies and `GEMINI.md`, and `rigseal setup` adds a hook that denies calls to a changed server. Built from its documentation, not yet tried in a live session; the same goes for the Codex gate.
- Copilot CLI and VS Code agent mode: `rigseal setup` adds a hook that denies calls to a changed server. Built from the documentation and VS Code's source, not yet tried in a live session. Now read as well: Copilot hook files, settings, agents and instructions, `.github/mcp.json`, plugin servers and VS Code profiles.
- Local scripts are tracked: the ones an MCP server's command, a hook, `statusLine`, `apiKeyHelper` or Codex `notify` names. Editing `tools/server.py` is now drift even when `.mcp.json` stays the same. It is reported, and calls are not denied. **They show up as new once: approve them, and commit `rigseal.lock`.**
- Devin, called Windsurf until June 2026: rigseal reads its MCP servers, hooks, skills, rules and workflows, in the new and the old folders. Changes are tracked, not blocked.
- `status` says when a setting turns an agent's hooks off, which also turns rigseal's gate off. R3 flags a repo that does it (`disableAllHooks`, `features.hooks`, `hooksConfig`).
- Teams that sign: approving a teammate's signed lock no longer makes it invalid on your machine. A signer missing from your `~/.rigseal/allowed_signers` means "approve it once", not "bad signature".
- Settings files are compared key by key. Changing the theme, model, effort or speed, or an agent rewriting the same settings, is no longer a change; neither is Codex noting that you trusted a hook or a folder, or git activity inside a skill that is a checkout. **Settings files, npx/uvx servers and skills with a `.git` folder show up once after the upgrade: approve them, and commit `rigseal.lock`.**
- `diff` and `approve` show what a server runs (program, package and version, host, env names), before and after, and which settings keys changed.
- After a pull, `diff` shows what changed since you approved it on this machine, also when you edited the same item yourself.
- Files git ignores inside a project's skill (`__pycache__`, `node_modules`) no longer count: CI and teammates don't have them.
- The first `setup` lists the project's MCP servers before it asks.
- Codex: "always allow" on one tool no longer blocks its server. It is still reported, as a settings change.
- Claude Code: servers added with `claude mcp add` (scope local) are now checked in git worktrees and in packages of a monorepo too, and `CLAUDE_CONFIG_DIR` is followed. A changed server got through there. **Using `CLAUDE_CONFIG_DIR`? Run `rigseal setup` again with it set.**
- More places where a changed server got through, found by comparing with the real programs. Claude Code: plugins from a marketplace on your own machine, plugins whose manifest has another name than their marketplace entry, servers and hooks declared in a marketplace entry, the main checkout's `settings.local.json` in a worktree, plugins in skill folders, `~/.claude/.config.json`. Codex: `<profile>.config.toml` and `.codex-plugin/plugin.json`. Copilot: its other plugin manifests. **You may be asked to approve these once.**
- Changes that went unnoticed: linked folders inside `rules/`, `commands/` and `agents/`, links inside a skill, Claude Code's saved workflows, skills in the packages of a monorepo (Claude Code, Cursor, `.agents/skills`), scripts behind `fileSuggestion`, `subagentStatusLine`, `gcpAuthRefresh` and Gemini's `discoveryCommand`, and instruction files named in Codex's and Gemini's config. **`check` can show these as new once.** An instruction file only your own config names now goes in your machine lock, not the repo's.
- In a container where the repo belongs to another user, git-ignored files no longer count. Without git, rigseal says that they do.
- A deleted skill no longer comes back as "added" because its `__pycache__` or an empty folder stayed.
- More scripts are found: behind a hook that sets `cwd`, Devin's `.devin/hooks.v1.json`, Codex's `commandWindows`, inside `bash -c '...'`, and after a variable set in the same line. One named by an absolute path goes in your machine lock, so clones and CI agree. They show up as new once.
- The advice for a merge conflict now also works when only `rigseal.lock.sig` conflicts, and the first `setup` in a clone names only the servers it allows and says what waits.
- GitHub Action: names from a pull request can't act as commands in the job log, and with several locks in one repo (`working-directory`) each has its own comment, code scanning category and right file paths. On a pull request that is open while you upgrade, delete the old comment by hand.
- More of Claude Code's settings that only change looks are no drift, nor is its `skills/.trash`.
- Codex: the servers of plugins in the newer format (`plugin.json` with `mcp.json`) are checked; a changed one got through. A plugin update shows the files that changed, not a new server and a whole new plugin.
- Copilot CLI: each installed plugin is an item of its own, not one per marketplace. They show up as new once, and the marketplaces as removed.
- Servers in a project's `.mcp.json` without the `mcpServers` wrapper, which VS Code accepts, are checked. So are those of Codex plugins with only Cursor's manifest. Picking a model in Devin, or an advisor model in Claude Code, is no drift.
- Claude Code: a plugin update that changes none of its files is no drift.
- Windows: servers added with `claude mcp add` are found, a signed lock written there holds on Linux and in CI, text is read as UTF-8, link targets are written the same everywhere, and a repo can't make rigseal open a file on another server (`\\host\share`). Tested by playing Windows on Linux only.
- Fewer false alarms: colour codes in shell scripts (`${NC}`), zero-width spaces in changelogs, `npx --prefix`. The script behind Claude Code's `headersHelper` is locked too.
- Reading a resource of a changed MCP server is denied in Claude Code and Codex too, not only its tools, and so are the skills it serves to Claude Code. Run `rigseal setup` once to update the hooks; in Codex, trust the changed hook again in `/hooks`.
- A call to an MCP server that is in no config file (claude.ai connectors, `--mcp-config`) now gives a warning, once a day per server. `"unknown_servers"` in `~/.rigseal/settings.json` denies them, or all but the ones you name: see [the reference](docs/reference.md#unknown-servers).
- The check before an MCP call stops after 20 seconds and denies the call, before the agent's own time limit passes. Odd config files in a repo that kept rigseal busy for minutes are read quickly, or refused. The host and command shown never hold part of a password.
- `approve` and `init --force` no longer drop entries they can't compare: when a lock would be written anew and one agent's config can't be read, or files are left out by a sparse checkout, they stop and name them. An unsigned lock never replaces a signed one in a repo that lists its signers.
- `setup` says when your own settings keep its hooks off. The git commands in messages work from a subfolder and in a sparse checkout.
- The GitHub Action checks a package with a lock of its own also when a pull request deletes that lock. Before, it looked at the lock at the repo's top instead.
- Signing: another git email in one repo no longer undoes the approvals of the others. When the key can't sign, rigseal says how to unlock it instead of how to stop signing. Two approves at the same time no longer lose one.
- When the signing key is missing, the error names the options that go on without it. `rigseal init` in a clone with a lock points to `setup`.
- Switching a hook off in Codex's `/hooks` is reported, and `status` says so when it is rigseal's. A VS Code input of type `command` counts as part of the server that uses it. The Codex app's looks are no drift.
- `setup` takes its hooks out again when the first lock can't be written, say because the key can't sign. They would have blocked every MCP call.
- R13 leaves Russian words with a Latin part alone, unless every Cyrillic letter in them looks like a Latin one.
- `watch` goes on when one agent's config is broken, and no longer calls a change approved when the machine lock is gone. `approve` warns before it asks, not after, when other projects' approvals would be lost.
- `scan` says so when the folder holds nothing an agent loads. A tunnel address (ngrok) in a tutorial is no longer HIGH.
- A running Claude Code no longer makes its installed plugins look changed.
- Fewer false alarms: a script's own `-c`/`-e` arguments, `cmd /c npx`, `irm ... | iex`, joined emoji, Persian text, local addresses, `uvx -p`, and every way to write `allowed-tools`.
- Reads a repo's `.codex/rules/` and the file `context.fileName` names in `~/.gemini/`. They show up as new once.
- An `approve` left open at its prompt no longer undoes one made in another terminal.
- `setup` and `setup --remove` go on with the other agents when one agent's settings can't be written, and exit 2. A settings file `setup` can't rewrite (say, one with comments) is named and skipped too. If that leaves no agent, nothing is changed.
- What git ignores in a project (a skill, command, settings or instruction file of your own) goes in your machine lock, not in `rigseal.lock`, where every clone and CI reported it as removed. **It shows up once as removed from the repo's lock and new in yours: approve it, and commit `rigseal.lock`.**
- A skill that is a git submodule no longer differs in every worktree. It shows up once.
- In a sparse checkout, entries that are not on your disk are kept and counted in a note. When the repo's signer list is not on your disk, `check` fails and nothing is approved.
- `approve --key` without item names also signs locks that have no signature yet, and rigseal warns when a signature covers entries you haven't approved or a replaced lock drops some.
- Git's own `allowedSignersFile` no longer makes rigseal ask for a signed machine lock; only `~/.rigseal/allowed_signers` does.
- After an unsigned approve on a machine that signs, rigseal says why the lock doesn't count and how to stop signing.
- Lock and signature errors say what to do next, in the deny message and the pull request comment too.
- Without a signing key, `approve` keeps your approval on your machine, leaves a signed `rigseal.lock` alone and lists what someone who signs still has to approve. It refused everything.
- `approve db` works when only one pending item has that name.
- Hooks call rigseal by its full path when only your shell finds it. An app started from the macOS Dock doesn't look in `~/.local/bin`, so its hook failed and every MCP call was denied. Set up before? Run `rigseal setup --remove`, `rigseal setup`, then `rigseal approve`. `setup` also repairs a hook whose rigseal is gone, for example after you deleted a venv.
- Cursor and Codex: every workspace folder is checked, not only the first.
- `check` lists what a badly signed lock would have approved, in the pull request comment and SARIF too. It showed only the signature error.
- One agent's broken config no longer stops `diff`, `approve` and `scan` for the others. It is named, its lock entries are kept, and the exit code of `check`, `status` and `scan` is still 2.
- A lock folder inside the project is refused at session start too, not only before MCP calls.
- R3 flags a repo's `statusLine`, Codex `notify` and `GEMINI_CLI_*` env. R2 and R16 look through `env`. `.windsurfrules` is read like `.cursorrules`. A high finding is no longer hidden by a medium one of the same rule in an earlier file.
- A merge conflict in `rigseal.lock` gets a message that says what to do.
- `setup` accepts the hooks it adds itself, so there is no second approve.
- `approve` no longer asks for a signing key when only the machine lock changes and the signed lock is the repo's.
- From this version on, an upgrade of rigseal doesn't make the hooks report or deny items whose files did not change. Drift is the file hash plus the facts it doesn't cover (a link target, enabled).
- `check` fails when a lock describes an item wrongly: right hash, but made-up or outdated capabilities, details or file list (`outdated`). A pull request could use that to look harmless. `rigseal approve` writes the entry again.
- A settings file with a NUL character in a key is refused, as no agent needs one.

## 0.2.0 (2026-12-14)

Second audit. Security fixes first.

- The MCP gate no longer misses a server named like `x#2`, or one whose name holds an emoji or other odd characters.
- The Claude Code hook is installed with `onFailure: "block"`: a hook that crashes, times out or can't start now denies the call (Claude Code 2.1.295+). `rigseal setup` updates hooks installed before.
- The check before an MCP call reads config files only. It takes a fraction of a second and a slow or hostile folder can't stall it.
- Text rules run in linear time. One crafted 16 KB file used to hang every command and time out the hook.
- The hook uses Claude Code's project folder, so `cd` into a nested repo no longer hides the project's servers.
- Hook input that can't be read, and a lock with a malformed key, deny instead of letting the call through.
- A lock that fails its signature shows everything as pending in `diff` and `approve`, as it already did for the hooks. Approving one item no longer re-signs entries nobody looked at.
- Writing a lock never goes through a link a repo planted as `rigseal.lock.tmp`. A repo lock must be a plain file, at most 64 MB, with project entries only.
- Names from a repo can't drive the terminal (escape codes, new lines, bidi marks) or pass for instructions in what the hooks tell the agent.
- A URL's `user:password@` part and the arguments of a command line no longer end up in `status` or in the lock. Entries that held them show as changed once.
- Plugin MCP servers are found in every form Claude Code reads: `.mcp.json` first, then the manifest's path, map or list. A packaged bundle no longer stops rigseal.
- Now tracked: Claude Code `rules/` folders and `.claude/CLAUDE.md`. They show as added once.
- Commands look at the repo around the current folder, as the hooks do.
- `setup` checks the signing key before it changes any file, and a key written into git config (1Password) no longer breaks it. The signer list is written only after signing worked, and `approve` warns when a new signature won't verify.
- No crash on: plugin records without a path (rigseal used to hash the current folder), odd shapes in `~/.claude.json`, a JSON file with a byte order mark, a folder that can't be listed, a damaged analysis cache.
- Bad hook input now exits 2 (it was ignored).
- `status` and `setup` check that rigseal's Claude Code hook sits under a matcher that fires for MCP calls. One moved under `Bash` showed as on; `setup` now adds a working one.
- `diff` and `check` before setup point to `rigseal setup`.
- R3 flags project settings whose `env` steers hooks and rigseal itself: `RIGSEAL_DIR`, `PATH`, `PYTHONPATH`, `LD_PRELOAD`, `NODE_OPTIONS`, `HOME` and similar. A repo could use them to point the hook at an empty lock folder.
- The MCP gate denies every call when `RIGSEAL_DIR` or `HOME` puts the machine lock folder at a relative path or inside the project, where the repo could plant its own lock. It checks this before reading any lock, and `setup` refuses such a folder.
- R2 and R16 read a whole command line written into `command` (`"bash -c ..."`, `"npx -y pkg"`). Before, these were missed.
- The GitHub Action fails (exit 2) when it can't fetch the base commit, instead of quietly checking against the pull request's own signer list.
- `setup` lists high findings before it asks, since locking approves them. It used to mention them after.
- `rigseal setup --remove` takes rigseal's hooks out and leaves every other hook alone. Uninstalling without it left hooks that deny every MCP call.
- Codex MCP gate: `rigseal hook codex` denies calls to a changed Codex MCP server, and `setup` adds it to `~/.codex/hooks.json`. It is installed with `onFailure: "block"`. While a Codex server has drifted, only calls that clearly belong to an unchanged server go through. Codex runs it only after you trust it in `/hooks`. Built from Codex's documented hook format; not yet tried against a live Codex.
- Codex `hooks.json` (user and project) is tracked.
- A hook starts in about 30 ms instead of 80: it no longer loads the full command line tool.
- A project's `skills`, `commands`, `agents` or `rules` folder that links out of the repo shows as one item with R12 (high). It used to show nothing.
- R16 no longer prints a package given as a URL, which can hold a token.
- With no machine lock, the hooks deny MCP calls instead of letting them through. Deleting `~/.rigseal/machine.lock` used to turn the gate off.
- `rigseal --version` prints the version (#9, thanks @nodearray).
- VS Code's user folder is found on Windows too (#10, thanks @grenver).

## 0.1.0 (2026-11-09)

First public version.

- Inventory for Claude Code, Codex, Cursor, VS Code/Copilot and the shared `~/.agents/skills` folder.
- `rigseal setup` adds the hooks to the agents you use and locks what they load.
- `init`, `diff`, `approve`, `check`: machine and repo locks, signed with your SSH key.
- `rigseal hook`: denies tool calls to an MCP server that changed since the last approve (Claude Code and Cursor).
- `rigseal watch`: shows drift as soon as it appears.
- `rigseal scan`: rules R1 to R18, with SARIF output.
- GitHub Action: fails a PR that changes agent config without an approved lock.
- `status` prints a short summary (`--all` for every item), `scan` hides low findings (`--all` shows them), and a changed plugin shows file counts and new capabilities (`diff --files` lists the files).
