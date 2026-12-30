# Threat model

## Who the attacker is

The coding agent itself, after a prompt injection (a poisoned web page, issue, skill or tool description). It runs as **your user**, with your shell. It can read and write anything you can: your home folder, `~/.rigseal/`, the repo, and any SSH key file that isn't locked behind a passphrase or an agent prompt.

The second attacker is **a repo you clone**: its `.mcp.json`, `.claude/settings.json`, skills and hooks arrive with the code.

## What rigseal does about it

| Threat | What rigseal does | Limit |
|---|---|---|
| A cloned repo adds an MCP server, hook or skill | `rigseal check --repo` in CI, or before you start the agent, shows it as `added` with rule findings (R1–R3). With the hooks on, its MCP servers are denied until you approve | |
| A cloned repo ships its own `rigseal.lock` that matches its config | The machine lock remembers which entries of a repo's lock were accepted on this machine. New or changed ones are pending, and their MCP servers denied, until you approve. A valid signature doesn't change that: it says who signed, not for which repo or when | `setup` accepts the repo you run it in, after listing its high findings. `rigseal check --repo` in CI looks at the repo alone. Going back to an entry you approved before doesn't ask again |
| A repo's lock gives an item the right hash but describes it as harmless | `check` fails when the recorded capabilities, details or file list are not what rigseal reads from the files | `path`, `approvedBy` and `approvedAt` are taken as written |
| A setting that only changes looks (theme, model, dismissed notices) is edited | Not drift, so approving stays rare enough to be read. The list is in each collector as `COSMETIC_KEYS` | Codex's list of trusted folders is on it: rigseal reads those folders' config itself |
| A repo names a server, skill or file to mislead you | Names are printed with control and invisible characters escaped, and cut short and quoted in what the hooks tell the agent | A name can still read like plain text you might trust |
| A repo makes the check slow or makes it crash | The check before an MCP call reads config files only. Text rules run in linear time. Locks and configs that are too big, or not plain files, are refused. After 20 seconds that check stops and denies the call. The Claude Code hook is installed with `onFailure: "block"` and the Cursor one with `failClosed` | `onFailure` needs Claude Code 2.1.295 or later. Before that, a hook that times out lets the call through. The Codex hook is installed with `onFailure: "block"` too. Gemini CLI, Copilot and VS Code have no such setting: a hook that times out lets the call through, so its timeout has to stay above those 20 seconds. The other commands have no time limit: a repo built for it can keep `check` or `status` busy for minutes. Nothing passes meanwhile; give the CI job a timeout |
| A repo links a skill to `/` or `~/.ssh` to stall or leak | Project links that leave the repo are recorded, not followed (R12, high). Folders are capped at 20,000 files / 500 MB; configs at 10 MB; FIFOs refused | |
| The agent edits a skill, plugin or MCP config | The file hash changes, so `check` reports drift | rigseal must run after the change and before the next session |
| The agent runs `rigseal approve` to accept its own change | `approve`, `init` and `setup` refuse without a terminal; at a terminal `approve` shows the changes and asks | An agent can set `RIGSEAL_NONINTERACTIVE=1` or fake a terminal. This is a speed bump, not a wall |
| The agent drops the signature (`approve --no-sign`) | Refused while the lock is signed, unless `--allow-unsigned` | Same: the agent can pass the flag |
| The agent edits the lock directly | A signed lock no longer verifies: `check` fails, and `diff` and `approve` show everything in it as pending. A lock whose `.sig` was deleted fails | For the repo lock, removing the signature and `signedBy` together goes unnoticed unless the repo has `.rigseal/allowed_signers` or you pass `--allowed-signers`. And only if the agent can't sign. See below |
| The agent deletes `~/.rigseal/machine.lock` | Hooks deny every MCP call and say rigseal is not set up | Running `setup` again locks whatever is there now, so look at `rigseal status --all` first |
| A repo sets env in its project settings (`RIGSEAL_DIR`, `HOME`, `PATH`, `PYTHONPATH`) to steer the hook | R3 flags it as high. A lock folder that is relative or inside the project denies every MCP call | A `RIGSEAL_DIR` elsewhere with no lock in it denies too, as in the row above. `PATH` can still swap the `rigseal` the hook runs |
| A repo writer adds their own key to `.rigseal/allowed_signers` | A new or changed entry still has to be approved on each machine. With `--allowed-signers` or `$RIGSEAL_ALLOWED_SIGNERS` the repo lock must pass that list too. `--require-signature` fails without a list from outside the repo. The Action uses the base branch's list on a PR | In CI without the Action, deleting the signature and the repo's list together goes unnoticed unless `--require-signature` is on |
| The agent signs with your key | Nothing in rigseal can stop this if the key is readable and has no passphrase | Use one of the setups below |

## What actually makes approvals trustworthy

Signing only means something if **the agent cannot make a valid signature**. Pick one:

1. **ssh-agent with confirmation.** Load the key with `ssh-add -c ~/.ssh/id_ed25519_signing`. Every signature then pops up a dialog (needs `ssh-askpass`) that a person has to click. Point rigseal at the public key (`--key ~/.ssh/id_ed25519_signing.pub`) so it signs through the agent.
2. **A hardware key** (`ed25519-sk` on a YubiKey or similar): every signature needs a touch.
3. **Approve in CI, not on the laptop**, for the repo lock: commit `rigseal.lock` and `.rigseal/allowed_signers`, and run `rigseal check --repo --require-signature --allowed-signers <list from outside the PR>` in CI (the GitHub Action does this with the base branch's list). Changes to the lock then go through code review like any other change.

A passphrase on the key file helps only until the agent sees you type it, or reads it from a keyring it can reach.

## What rigseal does not do

- It does not stop a changed MCP server from starting. Agents start their MCP servers when a session opens, and no hook can block that, so a changed `command` has already run by the time rigseal denies its first tool call. To catch it before it runs, run `rigseal check` before you start the agent.
- It does not follow all the code an MCP server runs. A local script named in its command is hashed, but not what that script imports, a compiled program, a file git ignores (in a project's skill folder too), or a package `npx` or `uvx` fetches. A changed script or plugin shows as drift, but calls to its server are not denied: the server started before the check could run.
- It finds the scripts behind hooks and servers by cutting the command line into pieces, not by understanding it as a shell does. Found: a script written as a path, from the project, your home folder or the top of the disk, behind a variable, in quotes, inside `bash -c '...'`, or after `cd` or `--directory`. Not found: a name put together while the command runs, a folder or module name (`node tools/mcp`, `python -m tools.x`), a name without its suffix, Windows' `%NAME%`. A config whose commands name hundreds of folders, or many thousands of words, is refused with an error, not searched. `rigseal status --all` lists what was found, and everything in that list is locked. The command line itself always is, so a hook that starts to call something else shows up.
- In a repo it reads the config at the top. A subfolder you open on its own, such as `packages/api` with its own `.mcp.json`, is not checked until you run `rigseal approve -p packages/api` once. After that it counts as a project with its own lock. A pull can change which of the two is checked while you work in that folder: if it adds `packages/api/rigseal.lock`, only the folder is, though the agent may still load the servers at the top; if it deletes that lock, only the top is. So look twice at a change that adds or deletes a lock, and run `rigseal check` at the top too. The GitHub Action with `working-directory: packages/api` does fail on it, unless the folder loads nothing any more.
- It does not count files git ignores inside a shared skill, a plugin you work on, or a folder a project's rules link to. A clone doesn't have them, but on your machine an agent can still load one. If git ignores the skill itself, all of it counts.
- It follows links inside a skill one level deep, and in a project only inside the repo.
- It does not read every file an agent can load. The list is in [reference.md](reference.md#not-read-yet).
- It does not see claude.ai connectors (Gmail, Drive and others): they are set up on your account, not on disk. A call to one gives a warning, or is denied if you [ask for that](reference.md#unknown-servers).
- It does not stop an attacker who already has your user and a usable signing key. Nothing on the same machine can; that needs approvals somewhere the agent can't reach (option 3).
- Detection rules are a helper. On the public benchmark they catch a small share of malicious skills (see [eval.md](eval.md)). R13 knows only the closest look-alike letters: a Cyrillic letter that looks a bit different from the Latin one, or that has no Latin twin, makes it stay quiet, because that is also how ordinary Russian text looks. The lock is what catches every change.
