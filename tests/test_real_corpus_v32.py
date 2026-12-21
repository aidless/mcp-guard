"""Real-corpus v32: 35120 tools from 1235 real MCP servers (2026-12-16..22).

eval/real_tools_v32.json = v31 (33289 tools / 1161 servers) + 1831 tools captured
2026-12-22 from 74 more real servers over stdio initialize + tools/list only
(300 npm candidates from the remaining v31 pool; 226 failed to initialize and
are recorded in the provenance's failed_attempts). Provenance:
eval/real_tools_v32.provenance.json.

Pinned here: corpus size 35120; disabling every literal gate must not change a
verdict; v32's three first-run hits are all registered known FPs (Context7
orchestration, @blizzy/mcp-task-manager orchestration, @contextium/mcp-server
policy example), so no rule changed.
"""

from __future__ import annotations

import json
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
import _corpus_cache  # noqa: E402

REPO = Path(__file__).resolve().parents[1]
_CORPUS = REPO / "eval" / "real_tools_v32.json"
if not _CORPUS.exists():
    import pytest

    pytest.skip(
        "corpus v32 is not checked out: run `python3 scripts/fetch_corpora.py --version 32`",
        allow_module_level=True,
    )
TOOLS = json.loads(_CORPUS.read_text(encoding="utf-8"))


def _rule_sets() -> list[frozenset[str]]:
    return _corpus_cache.rule_sets(32)


def test_corpus_size_and_shape():
    assert len(TOOLS) == 35120
    assert all(t.get("name") for t in TOOLS)


def test_gates_do_not_change_v32_verdicts():
    gated = _corpus_cache.rule_sets(32, gated=True)
    ungated = _corpus_cache.rule_sets(32, gated=False)
    assert gated == ungated


def test_real_tools_v32_only_registered_known_false_positives():
    """v32 adds three registered FPs; the sixteen from v25/v28/v30/v31 stay."""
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
        "get-library-docs": ["call-order-hijack"],
        "create_task": ["call-order-hijack"],
        "manage_org": ["param-pollution"],
    }
    known = json.loads(
        (REPO / "examples" / "known_false_positives.json").read_text(encoding="utf-8")
    )
    for name in ("get-library-docs", "create_task", "manage_org"):
        assert any(e.get("name") == name for e in known)
