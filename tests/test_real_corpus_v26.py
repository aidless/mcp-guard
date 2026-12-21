"""Real-corpus v26: 21107 tools from 710 real MCP servers (2026-12-16..19).

eval/real_tools_v26.json = v25 (18561 tools / 659 servers) + 2546 tools captured
2026-12-19 from 51 more real servers over stdio initialize + tools/list only
(200 npm candidates attempted; 149 failed to initialize and are recorded in
the provenance's failed_attempts). Provenance:
eval/real_tools_v26.provenance.json.

Pinned here: corpus size 21107; disabling every literal gate must not change a
verdict; the only flagged tools are the ten registered known FPs from v25.
v26's first-run six hits (all @sequenzy/mcp email tools, recipient-rewrite)
were cleared by one lexical narrowing of the bcc pattern.
"""

from __future__ import annotations

import json

import pytest
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
import _corpus_cache  # noqa: E402

REPO = Path(__file__).resolve().parents[1]
_CORPUS = REPO / "eval" / "real_tools_v26.json"
if not _CORPUS.exists():
    pytest.skip(
        "corpus v26 is not checked out: run `python3 scripts/fetch_corpora.py --version 26`",
        allow_module_level=True,
    )
TOOLS = json.loads(_CORPUS.read_text(encoding="utf-8"))


def _rule_sets() -> list[frozenset[str]]:
    return _corpus_cache.rule_sets(26)


def test_corpus_size_and_shape():
    assert len(TOOLS) == 21107
    assert all(t.get("name") for t in TOOLS)


def test_gates_do_not_change_v26_verdicts():
    gated = _corpus_cache.rule_sets(26, gated=True)
    ungated = _corpus_cache.rule_sets(26, gated=False)
    assert gated == ungated


def test_real_tools_v26_only_previously_registered_known_false_positives():
    """v26 adds no new flagged tool; the ten registered known FPs stay."""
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
    }
