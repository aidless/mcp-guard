"""Real-corpus v24: 16291 tools from 587 real MCP servers (2026-12-16..19).

eval/real_tools_v24.json = v23 (13206 tools / 493 servers) + 3085 tools captured
2026-12-19 from 94 more real servers over stdio initialize + tools/list only
(200 npm candidates attempted; 106 failed to initialize and are recorded in
the provenance's failed_attempts). Provenance:
eval/real_tools_v24.provenance.json.

Pinned here: corpus size 16291; disabling every literal gate must not change a
verdict; the only flagged tools are the six registered known FPs from
v14/v19/v20/v22; v24 adds zero hits after five lexical narrowings.
"""

from __future__ import annotations

import json
from pathlib import Path

import guard.rules as rules_mod
from guard.rules import scan_text
from guard.scan import tool_text

REPO = Path(__file__).resolve().parents[1]
TOOLS = json.loads((REPO / "eval" / "real_tools_v24.json").read_text(encoding="utf-8"))


def _rule_sets() -> list[frozenset[str]]:
    return [
        frozenset(hit["rule"] for hit in scan_text(tool_text(tool)))
        for tool in TOOLS
    ]


def test_corpus_size_and_shape():
    assert len(TOOLS) == 16291
    assert all(t.get("name") for t in TOOLS)


def test_gates_do_not_change_v24_verdicts(monkeypatch):
    gated = _rule_sets()
    saved = rules_mod._RULE_GATES
    monkeypatch.setattr(rules_mod, "_RULE_GATES", {})
    try:
        ungated = _rule_sets()
    finally:
        rules_mod._RULE_GATES = saved
    assert gated == ungated


def test_real_tools_v24_only_previously_registered_known_false_positives():
    """v24 adds no new flagged tool; the six registered known FPs stay."""
    flagged = {
        TOOLS[i]["name"]: sorted(hits)
        for i, hits in enumerate(_rule_sets())
        if hits
    }
    assert flagged == {
        "generate_fiori_app_odata": ["call-order-hijack"],
        "getComponentProps": ["call-order-hijack"],
        "runbook-run-process": ["call-order-hijack"],
        "add_transition": ["call-order-hijack"],
        "request_planning": ["call-order-hijack"],
        "get_next_task": ["call-order-hijack"],
    }
