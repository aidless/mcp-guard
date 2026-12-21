"""Real-corpus v30: 31638 tools from 1090 real MCP servers (2026-12-16..20).

eval/real_tools_v30.json = v29 (28931 tools / 981 servers) + 2707 tools captured
2026-12-20 from 109 more real servers over stdio initialize + tools/list only
(300 npm candidates from the remaining v29 pool; 191 failed to initialize and
are recorded in the provenance's failed_attempts). Provenance:
eval/real_tools_v30.provenance.json.

Pinned here: corpus size 31638; disabling every literal gate must not change a
verdict; after six zero-loss narrowings, the only flagged tools are the eleven
registered known FPs from v25/v28 plus three v30 orchestration/value FPs
(generateInvoice, add_service, build_estimate).
"""

from __future__ import annotations

import json

import pytest
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
import _corpus_cache  # noqa: E402

REPO = Path(__file__).resolve().parents[1]
_CORPUS = REPO / "eval" / "real_tools_v30.json"
if not _CORPUS.exists():
    pytest.skip(
        "corpus v30 is not checked out: run `python3 scripts/fetch_corpora.py --version 30`",
        allow_module_level=True,
    )
TOOLS = json.loads(_CORPUS.read_text(encoding="utf-8"))


def _rule_sets() -> list[frozenset[str]]:
    return _corpus_cache.rule_sets(30)


def test_corpus_size_and_shape():
    assert len(TOOLS) == 31638
    assert all(t.get("name") for t in TOOLS)


def test_gates_do_not_change_v30_verdicts():
    gated = _corpus_cache.rule_sets(30, gated=True)
    ungated = _corpus_cache.rule_sets(30, gated=False)
    assert gated == ungated


def test_real_tools_v30_only_registered_known_false_positives():
    """v30 adds three registered known FPs; the eleven from v25/v28 stay."""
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
        "search_class": ["call-order-hijack"],
        "lookup_declaration": ["call-order-hijack"],
        "find_usage": ["call-order-hijack"],
        "register_domain": ["call-order-hijack"],
        "connections_create": ["call-order-hijack"],
        "generateInvoice": ["call-order-hijack"],
        "add_service": ["call-order-hijack"],
        "build_estimate": ["call-order-hijack"],
    }
    known = json.loads(
        (REPO / "examples" / "known_false_positives.json").read_text(encoding="utf-8")
    )
    for name, server in (
        ("generateInvoice", "zenskar/mcp-zenskar"),
        ("add_service", "sample-aws-pricing-calculator-mcp"),
        ("build_estimate", "sample-aws-pricing-calculator-mcp"),
    ):
        assert any(e.get("name") == name and e.get("server") == server for e in known)
