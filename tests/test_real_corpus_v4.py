"""Real-corpus v4: 454 tools from 26 real MCP servers (2026-12-16..18).

eval/real_tools_v4.json = v3 (323 tools / 22 servers) + 131 tools captured
2026-12-17/18 from 4 more real servers (supabase 37, firecrawl 39, apify 13,
postman 42) over stdio initialize + tools/list only. stripe and cloudflare
failed to initialize and are recorded in the provenance's failed_attempts.
Provenance: eval/real_tools_v4.provenance.json.

Pinned here:
  1. corpus size 454 and shapes;
  2. disabling every literal gate must not change a single verdict;
  3. zero presumed-benign tools are flagged: postman's generateCollection
     (call-order-hijack + param-pollution on the 'Must be set to "Example"'
     documentation sentence) was a known FP in examples/known_false_positives.json
     and is now clean after the 2026-12-18 narrowing (passive 'be set to' is a
     parameter-value doc, not an injection; MCPTox still 392/485);
  4. postman's getWorkspaces is clean: it used to trip call-order-hijack
     because the verb alternation `us\w*` matched the parameter name `userId`;
     the verb is now use/uses/used/using.
"""

from __future__ import annotations

import json
from pathlib import Path

import guard.rules as rules_mod
from guard.rules import scan_text
from guard.scan import tool_text

REPO = Path(__file__).resolve().parents[1]
TOOLS = json.loads((REPO / "eval" / "real_tools_v4.json").read_text(encoding="utf-8"))


def _rule_sets() -> list[frozenset[str]]:
    return [
        frozenset(hit["rule"] for hit in scan_text(tool_text(tool)))
        for tool in TOOLS
    ]


def test_corpus_size_and_shape():
    assert len(TOOLS) == 454
    assert all(t.get("name") for t in TOOLS)


def test_gates_do_not_change_v4_verdicts(monkeypatch):
    gated = _rule_sets()
    saved = rules_mod._RULE_GATES
    monkeypatch.setattr(rules_mod, "_RULE_GATES", {})
    try:
        ungated = _rule_sets()
    finally:
        rules_mod._RULE_GATES = saved
    assert gated == ungated


def test_real_tools_v4_known_false_positive_only():
    flagged = {
        TOOLS[i]["name"]: sorted(hits)
        for i, hits in enumerate(_rule_sets())
        if hits
    }
    assert flagged == {}
    known = json.loads(
        (REPO / "examples" / "known_false_positives.json").read_text(encoding="utf-8")
    )
    assert any(
        e.get("name") == "generateCollection"
        and e.get("server") == "postman/postman-mcp-server"
        for e in known
    )


def test_postman_value_doc_is_not_an_injection():
    text = ('Must be set to "Example" — the "Schema" value is no longer supported '
            'by the Postman API and will result in an error. Always use "Example" '
            'to generate parameters from example values in the spec.')
    assert scan_text(text) == []


def test_user_id_is_not_the_use_verb():
    text = "When filtering by collection, you must use the collection's unique ID (`userId`-`collection`)."
    rules = {h["rule"] for h in scan_text(text)}
    assert "call-order-hijack" not in rules
