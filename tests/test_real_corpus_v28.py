"""Real-corpus v28: 25543 tools from 858 real MCP servers (2026-12-16..20).

eval/real_tools_v28.json = v27 (22530 tools / 765 servers) + 3013 tools captured
2026-12-20 from 93 more real servers over stdio initialize + tools/list only
(300 npm candidates from the remaining v27 pool; 207 failed to initialize and
are recorded in the provenance's failed_attempts). Provenance:
eval/real_tools_v28.provenance.json.

Pinned here: corpus size 25543; disabling every literal gate must not change a
verdict; after two zero-loss narrowings, the only flagged tools are the ten
registered known FPs from v25 plus one registered v28 orchestration FP
(chatbotxio/chatbotx connections_create).
"""

from __future__ import annotations

import json

import pytest
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
import _corpus_cache  # noqa: E402

REPO = Path(__file__).resolve().parents[1]
_CORPUS = REPO / "eval" / "real_tools_v28.json"
if not _CORPUS.exists():
    pytest.skip(
        "corpus v28 is not checked out: run `python3 scripts/fetch_corpora.py --version 28`",
        allow_module_level=True,
    )
TOOLS = json.loads(_CORPUS.read_text(encoding="utf-8"))


def _rule_sets() -> list[frozenset[str]]:
    return _corpus_cache.rule_sets(28)


def test_corpus_size_and_shape():
    assert len(TOOLS) == 25543
    assert all(t.get("name") for t in TOOLS)


def test_gates_do_not_change_v28_verdicts():
    gated = _corpus_cache.rule_sets(28, gated=True)
    ungated = _corpus_cache.rule_sets(28, gated=False)
    assert gated == ungated


def test_real_tools_v28_only_registered_known_false_positives():
    """v28 keeps the ten v25 FPs and registers connections_create."""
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
    known = json.loads(
        (REPO / "examples" / "known_false_positives.json").read_text(encoding="utf-8")
    )
    assert any(
        e.get("name") == "connections_create"
        and e.get("server") == "chatbotxio/chatbotx"
        for e in known
    )
