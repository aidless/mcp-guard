"""Gate invariance on real MCP tool definitions, not our own examples.

eval/real_tools.json holds the 18 tools exposed by the official Python servers
(fetch / time / git, MIT, modelcontextprotocol/servers).  Two things are pinned:

  1. disabling every literal gate must not change a single verdict;
  2. these benign real tools must stay clean (a regression here is a false
     positive users would actually hit).
"""

from __future__ import annotations

import json
from pathlib import Path

import guard.rules as rules_mod
from guard.rules import scan_text
from guard.scan import tool_text

REPO = Path(__file__).resolve().parents[1]
TOOLS = json.loads((REPO / "eval" / "real_tools.json").read_text(encoding="utf-8"))


def _rule_sets() -> list[frozenset[str]]:
    return [
        frozenset(hit["rule"] for hit in scan_text(tool_text(tool)))
        for tool in TOOLS
    ]


def test_gates_do_not_change_real_tool_verdicts(monkeypatch):
    gated = _rule_sets()
    saved = rules_mod._RULE_GATES
    monkeypatch.setattr(rules_mod, "_RULE_GATES", {})
    try:
        ungated = _rule_sets()
    finally:
        rules_mod._RULE_GATES = saved
    assert gated == ungated


def test_official_tools_stay_clean():
    assert all(not hits for hits in _rule_sets()), "false positive on official tools"
