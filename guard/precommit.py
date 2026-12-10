"""pre-commit entry point: scan changed MCP files, fail on rule hits.

Each file passed in is classified by shape, not by name:

  * has ``mcpServers`` (or ``mcp.servers``) -> a live config audit of that
    one file: every server is enumerated (stdio spawn or HTTP tools/list)
    and its tool descriptions are rule-scanned;
  * has ``tools`` (or is a bare list) -> scanned directly as tool definitions.

Anything else is skipped silently (exit 0 for that file): pre-commit file
patterns are broader than the configs we care about, and a random JSON file
is not a finding.  Unparseable files that *do* look like ours (name match is
the caller's pattern job) fail loudly -- a config you cannot parse is a
config your agent will not load either, and silence would hide it.

    python -m guard.precommit path/to/.mcp.json path/to/tools.json
"""

from __future__ import annotations

import json
import sys
from pathlib import Path


def _load(path: Path):
    return json.loads(path.read_text(encoding="utf-8"))


def check_file(path: Path, timeout: float = 10.0) -> int:
    """Return 1 when this file carries a finding, else 0."""
    from guard.discover import live_audit_server, load_servers
    from guard.scan import scan_tool

    try:
        doc = _load(path)
    except (OSError, json.JSONDecodeError, UnicodeDecodeError) as exc:
        print(f"mcp-guard: cannot parse {path}: {exc}", file=sys.stderr)
        return 1
    if not isinstance(doc, dict):
        doc = {"tools": doc} if isinstance(doc, list) else {}

    servers = {}
    try:
        servers = load_servers(path)
    except (OSError, json.JSONDecodeError, UnicodeDecodeError):
        servers = {}
    if servers:
        hits = 0
        for name, cfg in servers.items():
            result = live_audit_server(name, cfg, timeout=timeout)
            live = result.get("live") or {}
            if live.get("status") == "ok" and live.get("flagged"):
                hits += live["flagged"]
                for tool in live.get("flagged_tools", []):
                    print(
                        f"{path}: server {name!r} tool {tool.get('name')!r} "
                        f"hits: {sorted({h.get('rule') for h in tool.get('hits', [])})}"
                    )
            elif live.get("status") == "error":
                print(
                    f"{path}: server {name!r} could not be enumerated: {live.get('error')}",
                    file=sys.stderr,
                )
        return 1 if hits else 0

    tools = doc.get("tools")
    if isinstance(tools, list):
        hits = 0
        for tool in tools:
            if not isinstance(tool, dict):
                continue
            result = scan_tool(tool)
            if result["flagged"]:
                hits += 1
                print(
                    f"{path}: tool {result.get('name')!r} hits: "
                    f"{sorted({h.get('rule') for h in result.get('hits', [])})}"
                )
        return 1 if hits else 0
    return 0


def main(argv: list[str] | None = None) -> int:
    args = list(sys.argv[1:] if argv is None else argv)
    timeout = 10.0
    files: list[str] = []
    i = 0
    while i < len(args):
        if args[i] == "--timeout" and i + 1 < len(args):
            timeout = float(args[i + 1])
            i += 2
        else:
            files.append(args[i])
            i += 1
    rc = 0
    for name in files:
        if check_file(Path(name), timeout=timeout):
            rc = 1
    return rc


if __name__ == "__main__":
    raise SystemExit(main())
