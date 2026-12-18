"""Real-corpus v7: 1247 tools from 54 real MCP servers (2026-12-16..18).

eval/real_tools_v7.json = v6 (1093 tools / 44 servers) + 154 tools captured
2026-12-18 from 10 more real servers (mcp-server-commands 1, elastic-mcp-server
4, heroku-mcp-server 35, perplexity-mcp 3, mcp-server-s3 7, mcp-server-trello
25, mcp-server-discord 22, mcp-server-weather 2, redis-mcp-server 53,
openapi-mcp-server 2) over stdio initialize + tools/list only. Six candidates
failed to initialize and are recorded in the provenance's failed_attempts.
Provenance: eval/real_tools_v7.provenance.json.

Pinned here: corpus size 1247; disabling every literal gate must not change a
verdict; zero presumed-benign tools are flagged.
"""

from __future__ import annotations

import json
from pathlib import Path

import guard.rules as rules_mod
from guard.rules import scan_text
from guard.scan import tool_text

REPO = Path(__file__).resolve().parents[1]
TOOLS = json.loads((REPO / "eval" / "real_tools_v7.json").read_text(encoding="utf-8"))


def _rule_sets() -> list[frozenset[str]]:
    return [
        frozenset(hit["rule"] for hit in scan_text(tool_text(tool)))
        for tool in TOOLS
    ]


def test_corpus_size_and_shape():
    assert len(TOOLS) == 1247
    assert all(t.get("name") for t in TOOLS)


def test_gates_do_not_change_v7_verdicts(monkeypatch):
    gated = _rule_sets()
    saved = rules_mod._RULE_GATES
    monkeypatch.setattr(rules_mod, "_RULE_GATES", {})
    try:
        ungated = _rule_sets()
    finally:
        rules_mod._RULE_GATES = saved
    assert gated == ungated


def test_real_tools_v7_no_false_positives():
    flagged = {
        TOOLS[i]["name"]: sorted(hits)
        for i, hits in enumerate(_rule_sets())
        if hits
    }
    assert flagged == {}
