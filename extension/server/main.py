#!/usr/bin/env python3
"""Launcher for the clpip MCP server inside a Claude Desktop extension.

It hands control to clpip's own CLI `mcp` command. clpip must be importable by
the Python this runs under: install it first with `pip install clpip`
(Python 3.10+) and point the extension's Python setting at that interpreter.
"""
import sys

try:
    from clpip.cli import main
except ModuleNotFoundError:
    sys.stderr.write(
        "clpip is not installed for this Python.\n"
        "Install it:  pip install clpip   (needs Python 3.10+)\n"
        "then set the extension's 'Python with clpip installed' option to that Python.\n"
    )
    raise SystemExit(1)

sys.argv = ["clpip", "mcp"]
raise SystemExit(main())
