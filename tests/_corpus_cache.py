"""Shared scan cache for the versioned real-corpus regression tests.

Every ``eval/real_tools_vN.json`` is a strict prefix of the latest corpus
(``real_tools_v24.json``): each new version appends captures and never
rewrites earlier tools.  Scanning every version from scratch therefore
re-scanned the same tools up to 24 times and pushed the full suite past
10 minutes (mutation-control times the baseline pytest at 300 s).

This module scans the latest corpus incrementally, once with gates on and
once with gates off, and serves any earlier version as a prefix slice after
asserting the prefix relation still holds (so a corpus rebuild that breaks
the invariant fails loudly instead of testing the wrong rows).
"""
from __future__ import annotations

import json
from pathlib import Path

import guard.rules as rules_mod
from guard.rules import scan_text
from guard.scan import tool_text

REPO = Path(__file__).resolve().parents[1]
LATEST = 24

_tools: list[dict] | None = None
_verdicts: dict[bool, list[frozenset[str]]] = {True: [], False: []}


def latest_tools() -> list[dict]:
    global _tools
    if _tools is None:
        path = REPO / "eval" / f"real_tools_v{LATEST}.json"
        _tools = json.loads(path.read_text(encoding="utf-8"))
    return _tools


def load_tools(version: int) -> list[dict]:
    path = REPO / "eval" / f"real_tools_v{version}.json"
    return json.loads(path.read_text(encoding="utf-8"))


def _verdicts_upto(n: int, gated: bool) -> list[frozenset[str]]:
    """Verdicts for the first n tools of the latest corpus, cached per mode."""
    tools = latest_tools()
    out = _verdicts[gated]
    if len(out) < n:
        start = len(out)
        saved = rules_mod._RULE_GATES
        if not gated:
            rules_mod._RULE_GATES = {}
        try:
            for tool in tools[start:n]:
                out.append(frozenset(h["rule"] for h in scan_text(tool_text(tool))))
        finally:
            rules_mod._RULE_GATES = saved
    return out[:n]


def rule_sets(version: int, *, gated: bool = True) -> list[frozenset[str]]:
    tools = load_tools(version)
    latest = latest_tools()
    n = len(tools)
    if n > len(latest) or latest[:n] != tools:
        raise AssertionError(
            f"eval/real_tools_v{version}.json is not a prefix of "
            f"real_tools_v{LATEST}.json; the shared scan cache cannot be used"
        )
    return _verdicts_upto(n, gated)
