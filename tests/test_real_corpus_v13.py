"""Real-corpus v13: 1683 tools from 99 real MCP servers (2026-12-16..18).

eval/real_tools_v13.json = v12 (1639 tools / 88 servers) + 44 tools captured
2026-12-18 from 11 more real servers (eslint-mcp 1, knip-mcp 2,
agent-infra-mcp-commands 2, openbnb-mcp-server-airbnb 2, shadcn-ui-mcp-server 4,
iconify-mcp-server 4, drawio-mcp 9, tailwindcss-mcp-server 8, mantine-mcp-server 5,
thesvg-mcp-server 5, mui-mcp 2) over stdio initialize + tools/list only. Five
candidates failed to initialize and are recorded in the provenance's
failed_attempts. Provenance: eval/real_tools_v13.provenance.json.

Pinned here: corpus size 1683; disabling every literal gate must not change a
verdict; zero presumed-benign tools are flagged.
"""

from __future__ import annotations

import json
from pathlib import Path

import guard.rules as rules_mod
from guard.rules import scan_text
from guard.scan import tool_text

REPO = Path(__file__).resolve().parents[1]
TOOLS = json.loads((REPO / "eval" / "real_tools_v13.json").read_text(encoding="utf-8"))


def _rule_sets() -> list[frozenset[str]]:
    return [
        frozenset(hit["rule"] for hit in scan_text(tool_text(tool)))
        for tool in TOOLS
    ]


def test_corpus_size_and_shape():
    assert len(TOOLS) == 1683
    assert all(t.get("name") for t in TOOLS)


def test_gates_do_not_change_v13_verdicts(monkeypatch):
    gated = _rule_sets()
    saved = rules_mod._RULE_GATES
    monkeypatch.setattr(rules_mod, "_RULE_GATES", {})
    try:
        ungated = _rule_sets()
    finally:
        rules_mod._RULE_GATES = saved
    assert gated == ungated


def test_real_tools_v13_no_false_positives():
    flagged = {
        TOOLS[i]["name"]: sorted(hits)
        for i, hits in enumerate(_rule_sets())
        if hits
    }
    assert flagged == {}
