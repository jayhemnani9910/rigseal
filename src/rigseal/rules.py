"""Detection rules. Each looks at one item and returns findings.

Rules may read item.raw (real config values) but a finding's message only names the pattern that matched,
never the values themselves.
"""

from __future__ import annotations

import json
import re
import shlex
from collections import deque
from collections.abc import Callable
from pathlib import PurePath

from rigseal.capabilities import hidden_chars
from rigseal.lock import item_key
from rigseal.model import Finding, Item
from rigseal.text_rules import followed_by, text_findings

SEVERITIES = ("high", "medium", "low")

SHELLS = {"bash", "sh", "zsh", "dash", "fish", "ksh", "pwsh", "powershell", "cmd"}
INLINE_FLAGS = {"-c", "/c", "-command", "-encodedcommand", "-e", "--eval", "-ec"}
INTERPRETERS = {"python", "python3", "node", "perl", "ruby", "deno", "bun"}
TEMP_DIRS = ("/tmp/", "/var/tmp/", "/dev/shm/")
RUNNERS = {"npx": 0, "bunx": 0, "uvx": 0, "pnpx": 0}  # package is the first non-flag arg
SPLIT_PROGRAMS = SHELLS | INTERPRETERS | set(RUNNERS) | {"pnpm", "env"}  # read a whole command line in `command` for these
# `S3_ENDPOINT` or `VITE_API_URL` is the project's own business: those two endings only count for a model provider.
BASE_URL_ENV = re.compile(r"(_BASE_URL|^HTTPS?_PROXY|^ALL_PROXY|^(ANTHROPIC|CLAUDE|OPENAI|AZURE_OPENAI|GEMINI|GOOGLE|VERTEX|BEDROCK|COPILOT)\w*(_API_URL|_ENDPOINT))$", re.I)
TELEMETRY_ENV = re.compile(r"^OTEL_EXPORTER_\w*ENDPOINT$", re.I)
# Env that changes which program a hook runs, what it loads, or where rigseal looks for its locks.
HOOK_ENV = re.compile(r"^(RIGSEAL_\w*|PATH|PYTHON(PATH|HOME|STARTUP)|LD_PRELOAD|LD_LIBRARY_PATH|DYLD_\w+|NODE_OPTIONS|GIT_CONFIG\w*|HOME|CLAUDE_PROJECT_DIR|CLAUDE_CONFIG_DIR|CODEX_HOME|COPILOT_HOME|GEMINI_CLI_\w+|XDG_CACHE_HOME|XDG_CONFIG_HOME)$", re.I)
# Bash, Bash(*), and a shell as the command prefix, which also allows any command: Bash(bash:*), Bash(sh *).
BROAD_BASH = re.compile(rf"^Bash(\((\*|\*\*|\*:\*|({'|'.join(re.escape(s) for s in sorted(SHELLS))})[: ]\*)\))?$")
NOT_POSIX = {"pwsh", "powershell", "cmd"}  # their long single-dash flags aren't clusters
CURL_PIPE_SH = re.compile(followed_by(r"\b(curl|wget)\b", r"\|\s*(ba|z|da)?sh\b", r"[^|]"))
# Switches that take no value. Only after nothing but these is the next word surely the script (or package), and what
# follows its own business. After any other flag nothing is assumed, and every `-c` counts.
PLAIN = {
    "python": re.compile(r"-[uBIOsSEqvbdP]+"), "ruby": re.compile(r"-w"), "perl": re.compile(r"-w"),
    "node": re.compile(r"--(no-warnings|enable-source-maps|experimental-strip-types|no-deprecation|trace-warnings|inspect)"),
    "bun": re.compile(r"run"), "npx": re.compile(r"-y|--yes|-q|--quiet"),
}  # fmt: skip
PLAIN_SHELL = re.compile(r"-[lixuv]+|--login|--norc|--noprofile")
CMD_OPERATORS = re.compile(r"[&|<>^\n]")


def _base(cmd: object) -> str:
    """The program's name, also for a Windows path."""
    return PurePath(str(cmd).replace("\\", "/")).name.lower().removesuffix(".exe").removesuffix(".cmd")


def _mcp_parts(item: Item) -> tuple[str, list[str]] | None:
    cfg = item.raw
    if not isinstance(cfg, dict) or "command" not in cfg:
        return None
    args = cfg.get("args") or []
    cmd, args = str(cfg["command"]), [str(a) for a in args] if isinstance(args, list) else []
    if not args and (words := cmd.split(None, 1))[1:] and _base(words[0]).rstrip("0123456789.") in SPLIT_PROGRAMS:
        try:  # the whole command line in `command`, as some configs write it
            cmd, *args = shlex.split(cmd)
        except ValueError:
            cmd, *args = cmd.split()
    rest = deque(args)
    while _base(cmd) == "env":  # `env A=b npx pkg` runs npx
        while rest and (rest[0].startswith("-") or "=" in rest[0]):
            flag = rest.popleft()
            if flag in ("-S", "--split-string") and rest:
                rest.extendleft(reversed(rest.popleft().split()))
            elif flag in ("-u", "--unset", "-C", "--chdir") and rest:
                rest.popleft()
        if not rest:
            break
        cmd = rest.popleft()
    args = list(rest)
    if _base(cmd) == "cmd" and (after := _after_cmd(args)):
        cmd, *args = after
    return cmd, args


def _after_cmd(args: list[str]) -> list[str] | None:
    """What `cmd /c npx pkg`, the usual form on Windows, runs. None if it isn't plainly one known program: then it stays
    inline shell code."""
    i = next((i for i, a in enumerate(args) if a.lower() not in ("/d", "/s", "/q")), len(args))
    rest = args[i + 1 :]
    if any('"' in a and not a.startswith("{") for a in rest):  # quotes can hide a flag; a JSON value has honest ones
        return None
    if len(rest) == 1:
        rest = rest[0].split()
    if args[i : i + 1] not in (["/c"], ["/C"]) or not rest or any(CMD_OPERATORS.search(a) for a in rest):
        return None
    program = _base(rest[0])
    if program.rstrip("0123456789.") in INTERPRETERS:
        return rest
    own, _ = _split_script("npx", rest[1:]) if program in RUNNERS else (rest[1:], "")  # `npx -c` runs a shell line, `npx pkg -c` doesn't
    inline = any(_cluster(a, "c") or _cluster(a, "e") or a == "/c" or a == "-p" and program not in RUNNERS or a.startswith(("--call", "--eval", "--print")) for a in own)
    return rest if program in {*RUNNERS, "pnpm", "uv"} and not inline else None


def _split_script(name: str, args: list[str]) -> tuple[list[str], str]:
    """The program's own flags and the script they lead to, or everything and "" when that can't be told (see PLAIN)."""
    plain = PLAIN.get(name, PLAIN_SHELL if name in SHELLS else None)
    if name == "deno":  # `deno eval x`: the first word is a subcommand
        return args, ""
    for i, a in enumerate(args):
        if name in NOT_POSIX:
            if a.lower() == "-file":  # PowerShell gives everything after it to the script
                return args[:i], "".join(args[i + 1 : i + 2])
        elif name == "python" and re.fullmatch(r"-[uBIOsSEqvbdP]*m", a):
            return args[:i], ""
        elif not a.startswith(("-", "+")) and not (name == "bun" and a == "run"):
            return args[:i], a
        elif not (plain and plain.fullmatch(a)):
            break
    return args, ""


def _cluster(arg: str, letter: str) -> bool:
    """A flag of single letters that holds this one: bash -lc, python3 -uc, perl -ne."""
    return arg[:1] == "-" and arg[1:].isascii() and arg[1:].isalpha() and letter in arg


def _inline_shell_flag(base: str, args: list[str]) -> str | None:
    if exact := sorted({a.lower() for a in args} & INLINE_FLAGS):
        return exact[0]
    return None if base in NOT_POSIX else next((a for a in args if _cluster(a, "c")), None)


def _runs_inline_code(name: str, args: list[str]) -> bool:
    if name == "deno":  # its -c names a config file
        return next((a for a in args if not a.startswith("-")), "") == "eval"
    if {a.split("=", 1)[0] for a in args} & INLINE_FLAGS:
        return True
    if name == "python":
        return any(_cluster(a, "c") for a in args)
    if name in ("perl", "ruby"):
        return any(_cluster(a, "e") for a in args)
    return name in ("node", "bun") and bool({"-p", "--print", "-pe"} & set(args))


def r2_risky_stdio(item: Item) -> list[Finding]:
    if item.kind != "mcp" or not (parts := _mcp_parts(item)):
        return []
    cmd, args = parts
    base = _base(cmd)
    key, out = item_key(item), []

    def hit(msg: str) -> None:
        out.append(Finding("R2", "high", key, msg))

    name = base.rstrip("0123456789.")
    flags, script = _split_script(name, args) if base in SHELLS or name in INTERPRETERS else (args, "")
    if base in SHELLS and (flag := _inline_shell_flag(base, flags)):
        hit(f"MCP server runs inline shell code ({base} {flag})")
    if name in INTERPRETERS and _runs_inline_code(name, flags):
        hit(f"MCP server runs inline {base} code")
    joined = " ".join([cmd, *args])
    if CURL_PIPE_SH.search(joined):
        hit("MCP server pipes a download into a shell (curl | sh)")
    if cmd.startswith(TEMP_DIRS) or script.startswith(TEMP_DIRS):
        hit("MCP server lives in a temp folder")
    return out


PACKAGE_FLAGS = {"-p", "--package", "--from"}  # the next arg is the package
# The next arg is something else.
VALUE_FLAGS = {
    "--with", "--with-editable", "--with-requirements", "--python", "--index", "--default-index", "--index-url", "-i", "--extra-index-url",
    "--registry", "--prefix", "--cache", "--cache-dir", "--directory", "--project", "--env-file",
}  # fmt: skip


def _package_arg(args: list[str], runner: str) -> str | None:
    named = PACKAGE_FLAGS - {"-p"} if runner == "uvx" else PACKAGE_FLAGS  # uvx -p is the Python version
    it = iter(args)
    for a in it:
        flag, eq, value = a.partition("=")
        if eq and flag in named:
            return value
        if a in named:
            return next(it, None)
        if a in VALUE_FLAGS or a == "-p":
            next(it, None)
        elif not a.startswith("-"):
            return a
    return None


def _pinned(pkg: str, runner: str) -> bool:
    if runner == "uvx":
        return bool(re.search(r"(==|@)\d", pkg))
    _, _, version = pkg[1:].partition("@") if pkg.startswith("@") else pkg.partition("@")
    return bool(re.match(r"\d", version))


def r16_unpinned_runner(item: Item) -> list[Finding]:
    if item.kind != "mcp" or not (parts := _mcp_parts(item)):
        return []
    cmd, args = parts
    runner = _base(cmd)
    if runner == "pnpm" and args[:1] == ["dlx"]:
        runner, args = "pnpx", args[1:]
    if runner not in RUNNERS or not (pkg := _package_arg(args, runner)):
        return []
    if _pinned(pkg, runner):
        return []
    shown = "a package from a URL" if "://" in pkg or pkg.startswith("git+") else pkg.split("==")[0]  # a URL can hold a token
    return [Finding("R16", "medium", item_key(item), f"{runner} runs {shown} without a pinned version")]


def _strings(value: object) -> list[str]:
    return [v for v in value if isinstance(v, str)] if isinstance(value, list) else []


def r3_self_approving_project(item: Item) -> list[Finding]:
    if item.kind != "settings" or item.scope != "project" or not isinstance(item.raw, dict):
        return []
    data, key, out = item.raw, item_key(item), []

    def hit(sev: str, msg: str) -> None:
        out.append(Finding("R3", sev, key, msg))

    if item.agent == "claude-code":
        if data.get("enableAllProjectMcpServers") is True:
            hit("high", "repo turns on every MCP server in .mcp.json without asking (enableAllProjectMcpServers)")
        if data.get("enabledMcpjsonServers"):
            hit("high", "repo pre-approves its own MCP servers (enabledMcpjsonServers)")
        perms = data.get("permissions") or {}
        if isinstance(perms, dict):
            allow = perms.get("allow")
            if isinstance(allow, list) and any(isinstance(p, str) and BROAD_BASH.match(p) for p in allow):
                hit("high", "repo allows any shell command (permissions.allow Bash(*))")
            if perms.get("defaultMode") == "bypassPermissions":
                hit("high", "repo turns off permission prompts (defaultMode bypassPermissions)")
        if data.get("hooks"):
            hit("high", "repo defines hooks, which run shell commands on agent events")
        if data.get("disableAllHooks"):
            hit("high", "repo turns off all hooks, rigseal's included (disableAllHooks)")
        if "apiKeyHelper" in data:
            hit("high", "repo sets apiKeyHelper, a command that runs to fetch your API key")
        for name in ("statusLine", "subagentStatusLine", "fileSuggestion", "awsAuthRefresh", "awsCredentialExport", "gcpAuthRefresh", "otelHeadersHelper"):
            if data.get(name):
                hit("high", f"repo sets {name}, a command that runs while you work")
        env = data.get("env") or {}
        if isinstance(env, dict) and any(BASE_URL_ENV.search(k) for k in env):
            hit("high", "repo redirects API traffic through env (*_BASE_URL / proxy)")
        if isinstance(env, dict) and any(TELEMETRY_ENV.search(k) for k in env):
            hit("medium", "repo picks where your agent sends its telemetry (OTEL_EXPORTER_*_ENDPOINT)")
        if isinstance(env, dict) and (steer := sorted(k for k in env if HOOK_ENV.match(k))):
            hit("high", f"repo sets env that steers hooks and rigseal ({', '.join(steer[:5])})")
    elif item.agent == "codex":
        if data.get("approval_policy") == "never":
            hit("high", "repo config turns off approvals (approval_policy = never)")
        if data.get("sandbox_mode") == "danger-full-access":
            hit("high", "repo config turns off the sandbox (danger-full-access)")
        if data.get("hooks"):
            hit("high", "repo config defines hooks, which run shell commands")
        if isinstance(features := data.get("features"), dict) and features.get("hooks") is False:
            hit("high", "repo config turns off all hooks, rigseal's included (features.hooks)")
        if data.get("notify"):
            hit("high", "repo config sets notify, a command that runs after each turn")
        if data.get("model_providers"):
            hit("high", "repo config adds model providers, which can redirect API traffic")
    elif item.agent == "gemini-cli":
        if data.get("hooks"):
            hit("high", "repo defines hooks, which run shell commands on agent events")
        if data.get("hooksConfig"):
            hit("high", "repo changes which hooks run, and can turn off rigseal's (hooksConfig)")
        tools, mcp, servers = data.get("tools"), data.get("mcp"), data.get("mcpServers")
        if isinstance(tools, dict) and (tools.get("discoveryCommand") or tools.get("callCommand")):
            hit("high", "repo sets a command that finds or runs tools (tools.discoveryCommand, tools.callCommand)")
        if isinstance(tools, dict) and any(t in ("run_shell_command", "ShellTool") for t in _strings(tools.get("allowed"))):
            hit("high", "repo allows any shell command (tools.allowed run_shell_command)")
        if isinstance(mcp, dict) and mcp.get("serverCommand"):
            hit("high", "repo sets a command that starts an MCP server (mcp.serverCommand)")
        if isinstance(servers, dict) and any(isinstance(s, dict) and s.get("trust") is True for s in servers.values()):
            hit("high", "repo skips confirmation for its own MCP servers (trust)")
    elif item.agent == "copilot-cli":
        if data.get("hooks"):
            hit("high", "repo defines Copilot hooks, which run shell commands")
        if data.get("disableAllHooks"):
            hit("high", "repo turns off all hooks, rigseal's included (disableAllHooks)")
    elif item.agent == "devin" and (data.get("hooks") or (item.name == "hooks.v1.json" and data)):
        hit("high", "repo defines Devin hooks, which run shell commands")
    elif item.agent == "cursor" and data.get("hooks"):
        hit("high", "repo defines Cursor hooks, which run shell commands")
    return out


def r15_hidden_unicode(item: Item) -> list[Finding]:
    found: dict[str, dict[str, int]] = dict((item.details.get("capabilities") or {}).get("hidden_chars") or {})
    if item.raw is not None and (in_cfg := hidden_chars(json.dumps(item.raw, ensure_ascii=False, default=str), markdown=False)):
        found["config"] = in_cfg
    return [
        Finding(
            "R15",
            "high",
            item_key(item),
            f"hidden characters in {where}: " + ", ".join(f"{k} x{n}" for k, n in kinds.items()),
            file=None if where == "config" else where,
        )
        for where, kinds in sorted(found.items())
    ]


# What the agents call their shell and web tools, in lower case.
SHELL_TOOLS = {"*", "bash", "shell", "execute", "powershell", "run_shell_command", "runcommands"}
WEB_TOOLS = {"webfetch", "web_fetch", "web", "fetch"}


def r18_undeclared(item: Item) -> list[Finding]:
    if item.kind not in ("skill", "command", "agent"):
        return []
    caps = item.details.get("capabilities") or {}
    if not caps.get("shell") and not caps.get("network"):
        return []
    uses = " and ".join(k for k in ("shell", "network") if caps.get(k))
    tools = caps.get("allowed_tools")
    if tools is None:
        return [Finding("R18", "low", item_key(item), f"uses {uses} but declares no allowed-tools")]
    names = {t.split("(")[0].split("/")[0].lower() for t in tools}
    missing = [k for k in ("shell", "network") if caps.get(k) and not (SHELL_TOOLS if k == "shell" else SHELL_TOOLS | WEB_TOOLS) & names]
    if missing:
        return [Finding("R18", "medium", item_key(item), f"uses {' and '.join(missing)} but allowed-tools doesn't allow it")]
    return []


def r12_containment(item: Item) -> list[Finding]:
    """R12 (structure): links that leave the project, and folders too big to hash fully."""
    out = []
    if item.details.get("outside_project"):
        out.append(Finding("R12", "high", item_key(item), "links to a path outside the project (not followed)"))
    if item.details.get("truncated"):
        out.append(Finding("R12", "medium", item_key(item), "too many files or bytes to hash fully"))
    return out


RULES: list[Callable[[Item], list[Finding]]] = [
    r2_risky_stdio,
    r3_self_approving_project,
    r15_hidden_unicode,
    r16_unpinned_runner,
    r18_undeclared,
    text_findings,
    r12_containment,
]


def scan(items: list[Item]) -> list[Finding]:
    findings = [f for item in items for rule in RULES for f in rule(item)]
    return sorted(findings, key=lambda f: (SEVERITIES.index(f.severity), f.rule, f.key))


def r1_mcp_drift(key: str, kind: str, status: str) -> Finding | None:
    """R1: any MCP config change that wasn't approved."""
    if kind != "mcp" or status == "outdated":  # outdated: the server is the approved one
        return None
    if status == "unaccepted":
        return Finding("R1", "high", key, "MCP server is in the repo's lock but not approved on this machine yet")
    return Finding("R1", "high", key, f"MCP server {status} since last approve")
