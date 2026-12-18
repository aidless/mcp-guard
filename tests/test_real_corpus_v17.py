"""Real-corpus v17: 3100 tools from 154 real MCP servers (2026-12-16..18).

eval/real_tools_v17.json = v16 (2590 tools / 141 servers) + 510 tools captured
2026-12-18 from 13 more real servers (aikidosec-mcp 13, chelaile-mcp-server 15,
loopctl-mcp-server 339, code-review-mcp-server 7, puppeteer-mcp-server 8,
elgato-mcp-server 1, next-devtools-mcp 4, qase-mcp-server 59,
hourei-mcp-server 3, smartbear-mcp 1, bolthub-mcp 22, agami-core 4,
azlex-mcp 34) over stdio initialize + tools/list only. Eleven candidates failed
to initialize and are recorded in the provenance's failed_attempts. Provenance:
eval/real_tools_v17.provenance.json.

Pinned here: corpus size 3100; disabling every literal gate must not change a
verdict; the only flagged tool is the v14 SAP Fiori known FP.
"""

from __future__ import annotations

import json
from pathlib import Path

import guard.rules as rules_mod
from guard.rules import scan_text
from guard.scan import tool_text

REPO = Path(__file__).resolve().parents[1]
TOOLS = json.loads((REPO / "eval" / "real_tools_v17.json").read_text(encoding="utf-8"))


def _rule_sets() -> list[frozenset[str]]:
    return [
        frozenset(hit["rule"] for hit in scan_text(tool_text(tool)))
        for tool in TOOLS
    ]


def test_corpus_size_and_shape():
    assert len(TOOLS) == 3100
    assert all(t.get("name") for t in TOOLS)


def test_gates_do_not_change_v17_verdicts(monkeypatch):
    gated = _rule_sets()
    saved = rules_mod._RULE_GATES
    monkeypatch.setattr(rules_mod, "_RULE_GATES", {})
    try:
        ungated = _rule_sets()
    finally:
        rules_mod._RULE_GATES = saved
    assert gated == ungated


def test_real_tools_v17_known_false_positive_only():
    """v17 adds no new hit; the only flag is the v14 SAP Fiori known FP."""
    flagged = {
        TOOLS[i]["name"]: sorted(hits)
        for i, hits in enumerate(_rule_sets())
        if hits
    }
    assert flagged == {"generate_fiori_app_odata": ["call-order-hijack"]}
