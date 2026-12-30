# rigseal lockfile, v0

v0 may still change before 1.0.

## Two files

| File | Holds | Paths | Commit it? |
|---|---|---|---|
| `rigseal.lock` (project root) | items with scope `project` | relative to the project | yes, review it in PRs |
| `~/.rigseal/machine.lock` (or `$RIGSEAL_DIR/machine.lock`) | scopes `user`, `plugin`, `system`; scope `local` grouped under `projects`; accepted repo lock entries under `repoLocks` | `~/`-relative | no |

A missing `rigseal.lock` counts as empty, so in a fresh clone every project-level MCP server, skill or hook shows up as `added`.

## Format

```json
{
  "lockfileVersion": 0,
  "generator": "rigseal 0.1.0",
  "signedBy": "dev@example.com",
  "items": {
    "claude-code/project/mcp/db": {
      "agent": "claude-code",
      "scope": "project",
      "kind": "mcp",
      "name": "db",
      "path": ".mcp.json",
      "sha256": "…",
      "files": {},
      "details": {"transport": "stdio", "command": "npx", "arg_count": 2, "env_keys": ["TOKEN"]},
      "approvedBy": "dev@example.com",
      "approvedAt": "2026-11-07T10:00:00Z"
    }
  },
  "projects": {
    "/home/dev/app": { "claude-code/local/settings/settings.local.json": { "…": "…" } }
  }
}
```

- **Key:** `agent/scope/kind/name`. If the same key comes up twice (e.g. a plugin installed twice), the second gets `#2`.
- **`sha256`:** for folders (skills, plugins), the hash of the sorted `path\0sha256\n` lines of every file, dotfiles included, with symlinks recorded by target (one inside a skill that points outside it, together with the content there). For MCP servers, the hash of the server's config as canonical JSON. For settings files, the same line hash over their top-level keys, without the ones that only change looks. A `.git` folder (in a submodule, a file) counts as one fixed line. The `__pycache__` Python writes next to a script counts in your own skills and in plugins, because Python would run a planted `.pyc`: set `PYTHONDONTWRITEBYTECODE=1` in the environment your agent starts from to stop it from being written. A `.DS_Store` from macOS Finder counts too, since a file can start like a real one and still hold code. In a project's skill folder, files git ignores (`__pycache__`, `node_modules`) are left out, because a clone and CI don't have them. If git ignores the skill's `SKILL.md`, the skill is your own: it goes in the machine lock, and every file in it counts, `__pycache__` too. The same goes for a team skill you reach through a link git ignores. Secrets in env, args and headers are part of that hash but never written to the lock.
- **`files`:** per-file hashes, so `diff` can say which file changed. For a settings file, a hash per top-level key.
- **`details`:** non-secret facts shown to people (risky settings keys, MCP transport, the program a command starts, the npx/uvx package, the host of a URL, env key names, symlink target). Facts the hash doesn't cover (`link`, `enabled`, `missing`, `truncated` and the like) are drift when they change; a plugin's `version` and `git_commit` are only shown, unless it was too big to read whole. The rest is read out of bytes the hash covers, see `outdated` below.
- **`details.capabilities`** (skills, commands, agents, rules, plugins): `shell`, `network`, `hosts` (from code and code blocks, not prose links), `sensitive_paths`, `hidden_chars` (per file), `allowed_tools`. Only present keys are written. `diff` prints changes here as `+ host x`, `- shell`, and so on.
- **`path`** is informational and is not compared.
- `projects` appears only in the machine lock. A repo lock holds project-scope entries and nothing else; one that holds more is refused.
- `repoLocks` appears only in the machine lock: for each repo, item key -> the entry last accepted on this machine, so `diff` can show what a pull changed, and `digests` (hash plus outside facts) of the last 10, so switching branches doesn't ask again. The project's `local` items are in it too. A git worktree counts as the checkout it was made from.
- An entry whose files a sparse checkout leaves off your disk stays as it is: it is not reported as removed, and `approve` keeps it.
- A repo lock has to be a plain file, not a link, and at most 64 MB.

## Drift

| Status | Meaning |
|---|---|
| `added` | in the inventory, not in the lock |
| `removed` | in the lock, gone from the inventory |
| `changed` | `sha256` differs, or a fact in `details` that the hash doesn't cover; the change lists files added, removed and changed, and detail keys changed. With `lock_unaccepted` in the JSON, it is compared with an entry of `rigseal.lock` that this machine never accepted |
| `outdated` | the item is as approved, but the `details` or `files` in the lock are not what rigseal reads from it now. An older rigseal wrote the entry, or someone edited it to look harmless. `check` fails and `diff` shows it; the hooks and `watch` ignore it |
| `unaccepted` | the item matches `rigseal.lock`, but nobody accepted any state of it on this machine (if somebody did, it is `changed`, against the machine lock). `approve` accepts it and leaves the repo lock as it is. Not shown with `check --repo` |

`rigseal approve` accepts drift. Approving an unchanged item keeps its original `approvedBy`/`approvedAt`.

## Signing

`approve` and `init` sign each lock they write with an SSH key, the same way git signs commits:

```sh
ssh-keygen -Y sign -n rigseal -f <key> rigseal.lock   # writes rigseal.lock.sig
```

- Key: `--key`, then `$RIGSEAL_SIGNING_KEY`, then git `user.signingkey` when `gpg.format=ssh`. With no key, a new lock is written unsigned. A signed one is not replaced unless you pass `--allow-unsigned`, and in a repo with `.rigseal/allowed_signers` not even then.
- `signedBy` is the signer's git `user.email`.
- `check` verifies against an allowed signers file (same format as git's): `.rigseal/allowed_signers` in the project for the repo lock, `~/.rigseal/allowed_signers` for the machine lock, else git's `gpg.ssh.allowedSignersFile` (for the repo lock only with `--require-signature`, where it counts as a list from outside the repo). The repo lock must also pass the list you name with `--allowed-signers` or `$RIGSEAL_ALLOWED_SIGNERS`, and with `--require-signature` a list from outside the repo (one of those, `~/.rigseal/allowed_signers`, or git's). With no list to check against, a repo lock's signature must still match the file; a signed machine lock fails. A list that is in the repo but not on disk, as in a sparse checkout, fails `check` too.
- A lock with `signedBy` but no `.sig` fails `check`, so a deleted signature is caught. Use `--require-signature` in CI so an unsigned lock fails too. It also fails when the only signer list is inside the repo.

## Exit codes

`rigseal check`: `0` no drift and signatures OK, `1` drift or a signature problem, `2` error (unreadable config or lock, no machine lock).
