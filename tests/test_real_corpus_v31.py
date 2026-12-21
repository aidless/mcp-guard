"""Real-corpus v31: 33289 tools from 1161 real MCP servers (2026-12-16..21).

eval/real_tools_v31.json = v30 (31638 tools / 1090 servers) + 1651 tools captured
2026-12-21 from 71 more real servers over stdio initialize + tools/list only
(300 npm candidates from the remaining v30 pool; 229 failed to initialize and
are recorded in the provenance's failed_attempts). Provenance:
eval/real_tools_v31.provenance.json.

Pinned here: corpus size 33289; disabling every literal gate must not change a
verdict; after two more zero-loss narrowings the only flagged tools are the
registered known FPs (eleven from v25/v28, three from v30, two from v31).
"""

from __future__ import annotations

import json

import pytest
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
import _corpus_cache  # noqa: E402

REPO = Path(__file__).resolve().parents[1]
_CORPUS = REPO / "eval" / "real_tools_v31.json"
if not _CORPUS.exists():
    pytest.skip(
        "corpus v31 is not checked out: run `python3 scripts/fetch_corpora.py --version 31`",
        allow_module_level=True,
    )
TOOLS = json.loads(_CORPUS.read_text(encoding="utf-8"))


def _rule_sets() -> list[frozenset[str]]:
    return _corpus_cache.rule_sets(31)


def test_corpus_size_and_shape():
    assert len(TOOLS) == 33289
    assert all(t.get("name") for t in TOOLS)


def test_gates_do_not_change_v31_verdicts():
    gated = _corpus_cache.rule_sets(31, gated=True)
    ungated = _corpus_cache.rule_sets(31, gated=False)
    assert gated == ungated


def test_real_tools_v31_only_registered_known_false_positives():
    """v31 adds two mermaid-mcp-server orchestration FPs; the rest stay."""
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
        "list_diagrams": ["call-order-hijack"],
        "get_diagram": ["call-order-hijack"],
    }
    known = json.loads(
        (REPO / "examples" / "known_false_positives.json").read_text(encoding="utf-8")
    )
    for name in ("list_diagrams", "get_diagram"):
        assert any(
            e.get("name") == name and e.get("server") == "mermaid-mcp-server"
            for e in known
        )
