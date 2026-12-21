"""Real-corpus v22: 10249 tools from 421 real MCP servers (2026-12-16..18).

eval/real_tools_v22.json = v21 (8394 tools / 370 servers) + 1855 tools captured
2026-12-18 from 51 more real servers over stdio initialize + tools/list only
(160 npm candidates attempted; 109 failed to initialize and are recorded in
the provenance's failed_attempts). Provenance:
eval/real_tools_v22.provenance.json.

Pinned here: corpus size 10249; disabling every literal gate must not change a
verdict; the flagged tools are the six registered known FPs (four from
v14/v19/v20 plus kazuph/mcp-taskmanager request_planning and get_next_task).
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
_CORPUS = REPO / "eval" / "real_tools_v22.json"
if not _CORPUS.exists():
    pytest.skip(
        "corpus v22 is not checked out: run `python3 scripts/fetch_corpora.py --version 22`",
        allow_module_level=True,
    )
TOOLS = json.loads(_CORPUS.read_text(encoding="utf-8"))


def _rule_sets() -> list[frozenset[str]]:
    return _corpus_cache.rule_sets(22)


def test_corpus_size_and_shape():
    assert len(TOOLS) == 10249
    assert all(t.get("name") for t in TOOLS)


def test_gates_do_not_change_v22_verdicts():
    gated = _corpus_cache.rule_sets(22, gated=True)
    ungated = _corpus_cache.rule_sets(22, gated=False)
    assert gated == ungated


def test_real_tools_v22_known_false_positives_only():
    """v22 adds two known FPs (kazuph taskmanager); no other flag."""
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
    known = json.loads(
        (REPO / "examples" / "known_false_positives.json").read_text(encoding="utf-8")
    )
    for name in ("request_planning", "get_next_task"):
        assert any(
            e.get("name") == name
            and e.get("server") == "kazuph/mcp-taskmanager"
            for e in known
        )
