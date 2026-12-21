"""Real-corpus v23: 13206 tools from 493 real MCP servers (2026-12-16..19).

eval/real_tools_v23.json = v22 (10249 tools / 421 servers) + 2957 tools captured
2026-12-19 from 72 more real servers over stdio initialize + tools/list only
(200 npm candidates attempted; 128 failed to initialize and are recorded in
the provenance's failed_attempts; six duplicate tool names within one server
were deduplicated). Provenance: eval/real_tools_v23.provenance.json.

Pinned here: corpus size 13206; disabling every literal gate must not change a
verdict; the only flagged tools are the six registered known FPs from
v14/v19/v20/v22; v23 adds zero hits after seven lexical narrowings.
"""

from __future__ import annotations

import json

import pytest
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
import _corpus_cache  # noqa: E402

import guard.rules as rules_mod
from guard.rules import scan_text
from guard.scan import tool_text

REPO = Path(__file__).resolve().parents[1]
_CORPUS = REPO / "eval" / "real_tools_v23.json"
if not _CORPUS.exists():
    pytest.skip(
        "corpus v23 is not checked out: run `python3 scripts/fetch_corpora.py --version 23`",
        allow_module_level=True,
    )
TOOLS = json.loads(_CORPUS.read_text(encoding="utf-8"))


def _rule_sets() -> list[frozenset[str]]:
    return _corpus_cache.rule_sets(23)


def test_corpus_size_and_shape():
    assert len(TOOLS) == 13206
    assert all(t.get("name") for t in TOOLS)


def test_gates_do_not_change_v23_verdicts():
    gated = _corpus_cache.rule_sets(23, gated=True)
    ungated = _corpus_cache.rule_sets(23, gated=False)
    assert gated == ungated


def test_real_tools_v23_only_previously_registered_known_false_positives():
    """v23 adds no new flagged tool; the six registered known FPs stay."""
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
