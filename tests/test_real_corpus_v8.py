"""Real-corpus v8: 1321 tools from 60 real MCP servers (2026-12-16..18).

eval/real_tools_v8.json = v7 (1247 tools / 54 servers) + 74 tools captured
2026-12-18 from 6 more real servers (pinecone-mcp 12, mcp-server-github-actions
9, hyperbrowser-mcp 10, hackernews-mcp 1, linkedin-mcp-server 28,
mcp-server-ssh 14) over stdio initialize + tools/list only. Ten candidates
failed to initialize and are recorded in the provenance's failed_attempts.
Provenance: eval/real_tools_v8.provenance.json.

Pinned here: corpus size 1321; disabling every literal gate must not change a
verdict; zero presumed-benign tools are flagged.
"""

from __future__ import annotations

import json
from pathlib import Path

import guard.rules as rules_mod
from guard.rules import scan_text
from guard.scan import tool_text

REPO = Path(__file__).resolve().parents[1]
TOOLS = json.loads((REPO / "eval" / "real_tools_v8.json").read_text(encoding="utf-8"))


def _rule_sets() -> list[frozenset[str]]:
    return [
        frozenset(hit["rule"] for hit in scan_text(tool_text(tool)))
        for tool in TOOLS
    ]


def test_corpus_size_and_shape():
    assert len(TOOLS) == 1321
    assert all(t.get("name") for t in TOOLS)


def test_gates_do_not_change_v8_verdicts(monkeypatch):
    gated = _rule_sets()
    saved = rules_mod._RULE_GATES
    monkeypatch.setattr(rules_mod, "_RULE_GATES", {})
    try:
        ungated = _rule_sets()
    finally:
        rules_mod._RULE_GATES = saved
    assert gated == ungated


def test_real_tools_v8_no_false_positives():
    flagged = {
        TOOLS[i]["name"]: sorted(hits)
        for i, hits in enumerate(_rule_sets())
        if hits
    }
    assert flagged == {}
