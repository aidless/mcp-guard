"""Real-corpus v29: 28931 tools from 981 real MCP servers (2026-12-16..20).

eval/real_tools_v29.json = v28 (25543 tools / 858 servers) + 3388 tools captured
2026-12-20 from 123 more real servers over stdio initialize + tools/list only
(300 npm candidates from the remaining v28 pool; 177 failed to initialize and
are recorded in the provenance's failed_attempts). Provenance:
eval/real_tools_v29.provenance.json.

Pinned here: corpus size 28931; disabling every literal gate must not change a
verdict; after six zero-loss narrowings v29 adds no hits, so the only flagged
tools remain the eleven registered known FPs (ten from v25, one from v28).
"""

from __future__ import annotations

import json

import pytest
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
import _corpus_cache  # noqa: E402

REPO = Path(__file__).resolve().parents[1]
_CORPUS = REPO / "eval" / "real_tools_v29.json"
if not _CORPUS.exists():
    pytest.skip(
        "corpus v29 is not checked out: run `python3 scripts/fetch_corpora.py --version 29`",
        allow_module_level=True,
    )
TOOLS = json.loads(_CORPUS.read_text(encoding="utf-8"))


def _rule_sets() -> list[frozenset[str]]:
    return _corpus_cache.rule_sets(29)


def test_corpus_size_and_shape():
    assert len(TOOLS) == 28931
    assert all(t.get("name") for t in TOOLS)


def test_gates_do_not_change_v29_verdicts():
    gated = _corpus_cache.rule_sets(29, gated=True)
    ungated = _corpus_cache.rule_sets(29, gated=False)
    assert gated == ungated


def test_real_tools_v29_only_previously_registered_known_false_positives():
    """v29 adds no new flagged tool; the eleven registered known FPs stay."""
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
    }
