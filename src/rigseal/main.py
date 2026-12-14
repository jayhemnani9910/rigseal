"""The `rigseal` command. A hook runs before every MCP call, so it answers without loading the full CLI."""

from __future__ import annotations

import sys
from pathlib import Path


def main() -> None:
    args = sys.argv[1:]
    if len(args) == 2 and args[0] == "hook":
        from rigseal.core import AGENTS, run_hook

        if args[1] in AGENTS:
            reply, problem, code = run_hook(args[1], Path.home(), sys.stdin.buffer.read())
            if problem:
                print(problem, file=sys.stderr)
            if reply is not None:
                print(reply)
            sys.exit(code)
    from rigseal.cli import app

    app()
