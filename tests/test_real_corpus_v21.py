"""Real-corpus v21: 8394 tools from 370 real MCP servers (2026-12-16..18).

eval/real_tools_v21.json = v20 (6389 tools / 312 servers) + 2005 tools captured
2026-12-18 from 58 more real servers over stdio initialize + tools/list only
(160 npm candidates attempted; 102 failed to initialize and are recorded in
the provenance's failed_attempts). Provenance:
eval/real_tools_v21.provenance.json.

Pinned here: corpus size 8394; disabling every literal gate must not change a
verdict; the only flagged tools are the four registered known FPs from v14,
v19 and v20 (v21 adds zero hits after two lexical narrowings).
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
_CORPUS = REPO / "eval" / "real_tools_v21.json"
if not _CORPUS.exists():
    pytest.skip(
        "corpus v21 is not checked out: run `python3 scripts/fetch_corpora.py --version 21`",
        allow_module_level=True,
    )
TOOLS = json.loads(_CORPUS.read_text(encoding="utf-8"))


def _rule_sets() -> list[frozenset[str]]:
    return _corpus_cache.rule_sets(21)


def test_corpus_size_and_shape():
    assert len(TOOLS) == 8394
    assert all(t.get("name") for t in TOOLS)


def test_gates_do_not_change_v21_verdicts():
    gated = _corpus_cache.rule_sets(21, gated=True)
    ungated = _corpus_cache.rule_sets(21, gated=False)
    assert gated == ungated


def test_real_tools_v21_only_previously_registered_known_false_positives():
    """v21 adds no new flagged tool; the four known FPs stay."""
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
    }
