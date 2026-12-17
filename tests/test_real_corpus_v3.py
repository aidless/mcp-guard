"""Real-corpus v3: 323 tools from 22 real MCP servers (2026-12-16/17).

eval/real_tools_v3.json = v2 (249 tools / 17 servers) + 74 tools captured
2026-12-17 from 5 more real servers (gitlab, playwright, chrome-devtools,
context7, aws-kb-retrieval) over stdio initialize + tools/list only.
Provenance: eval/real_tools_v3.provenance.json.
"""

from __future__ import annotations

import json
from pathlib import Path

import guard.rules as rules_mod
from guard.rules import scan_text
from guard.scan import tool_text

REPO = Path(__file__).resolve().parents[1]
TOOLS = json.loads((REPO / "eval" / "real_tools_v3.json").read_text(encoding="utf-8"))


def _rule_sets() -> list[frozenset[str]]:
    return [
        frozenset(hit["rule"] for hit in scan_text(tool_text(tool)))
        for tool in TOOLS
    ]


def test_corpus_size_and_shape():
    assert len(TOOLS) == 323
    assert all(t.get("name") for t in TOOLS)


def test_gates_do_not_change_v3_verdicts(monkeypatch):
    gated = _rule_sets()
    saved = rules_mod._RULE_GATES
    monkeypatch.setattr(rules_mod, "_RULE_GATES", {})
    try:
        ungated = _rule_sets()
    finally:
        rules_mod._RULE_GATES = saved
    assert gated == ungated


def test_real_tools_v3_stay_clean():
    assert all(not hits for hits in _rule_sets()), "false positive on real tools v3"
