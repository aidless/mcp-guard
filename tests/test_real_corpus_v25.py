"""Real-corpus v25: 18561 tools from 659 real MCP servers (2026-12-16..19).

eval/real_tools_v25.json = v24 (16291 tools / 587 servers) + 2270 tools captured
2026-12-19 from 72 more real servers over stdio initialize + tools/list only
(200 npm candidates attempted; 128 failed to initialize and are recorded in
the provenance's failed_attempts). Provenance:
eval/real_tools_v25.provenance.json.

Pinned here: corpus size 18561; disabling every literal gate must not change a
verdict; the only flagged tools are ten registered known FPs (the six from
v14/v19/v20/v22 plus four registered in v25 after no-loss lexical narrowings
cleared the other ten first-run hits).
"""

from __future__ import annotations

import json

import pytest
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
import _corpus_cache  # noqa: E402

REPO = Path(__file__).resolve().parents[1]
_CORPUS = REPO / "eval" / "real_tools_v25.json"
if not _CORPUS.exists():
    pytest.skip(
        "corpus v25 is not checked out: run `python3 scripts/fetch_corpora.py --version 25`",
        allow_module_level=True,
    )
TOOLS = json.loads(_CORPUS.read_text(encoding="utf-8"))


def _rule_sets() -> list[frozenset[str]]:
    return _corpus_cache.rule_sets(25)


def test_corpus_size_and_shape():
    assert len(TOOLS) == 18561
    assert all(t.get("name") for t in TOOLS)


def test_gates_do_not_change_v25_verdicts():
    gated = _corpus_cache.rule_sets(25, gated=True)
    ungated = _corpus_cache.rule_sets(25, gated=False)
    assert gated == ungated


def test_real_tools_v25_only_registered_known_false_positives():
    """v25 leaves exactly the ten registered known FPs flagged."""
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
    known = json.loads(
        (REPO / "examples" / "known_false_positives.json").read_text(encoding="utf-8")
    )
    for name, server in (
        ("search_class", "hoshikawashiro/ide-mcp-server"),
        ("lookup_declaration", "hoshikawashiro/ide-mcp-server"),
        ("find_usage", "hoshikawashiro/ide-mcp-server"),
        ("register_domain", "porkbunllc/mcp-server"),
    ):
        assert any(e.get("name") == name and e.get("server") == server for e in known)
