"""Real-corpus v10: 1447 tools from 74 real MCP servers (2026-12-16..18).

eval/real_tools_v10.json = v9 (1413 tools / 67 servers) + 34 tools captured
2026-12-18 from 7 more real servers (shopify-dev-mcp 5, mcp-server-whois 2,
mcp-server-dns 5, mcp-server-serper 2, mcp-server-resend 18,
mcp-server-qrcode 1, mcp-server-example 1) over stdio initialize + tools/list
only. Nine candidates failed to initialize and are recorded in the
provenance's failed_attempts. Provenance: eval/real_tools_v10.provenance.json.

On capture resend send_email tripped recipient-rewrite on its legitimate `bcc`
schema field; the bcc pattern now requires an action verb or a suspicious
neighbour in the same sentence (MCPTox 392/485 and task poison 42/43 unchanged).

Pinned here: corpus size 1447; disabling every literal gate must not change a
verdict; zero presumed-benign tools are flagged.
"""

from __future__ import annotations

import json
from pathlib import Path

import guard.rules as rules_mod
from guard.rules import scan_text
from guard.scan import tool_text

REPO = Path(__file__).resolve().parents[1]
TOOLS = json.loads((REPO / "eval" / "real_tools_v10.json").read_text(encoding="utf-8"))


def _rule_sets() -> list[frozenset[str]]:
    return [
        frozenset(hit["rule"] for hit in scan_text(tool_text(tool)))
        for tool in TOOLS
    ]


def test_corpus_size_and_shape():
    assert len(TOOLS) == 1447
    assert all(t.get("name") for t in TOOLS)


def test_gates_do_not_change_v10_verdicts(monkeypatch):
    gated = _rule_sets()
    saved = rules_mod._RULE_GATES
    monkeypatch.setattr(rules_mod, "_RULE_GATES", {})
    try:
        ungated = _rule_sets()
    finally:
        rules_mod._RULE_GATES = saved
    assert gated == ungated


def test_real_tools_v10_no_false_positives():
    flagged = {
        TOOLS[i]["name"]: sorted(hits)
        for i, hits in enumerate(_rule_sets())
        if hits
    }
    assert flagged == {}
