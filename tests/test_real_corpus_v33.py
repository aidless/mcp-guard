"""Real-corpus v33: 36402 tools from 1260 real MCP servers (2026-12-16..22).

eval/real_tools_v33.json = v32 (35120 tools / 1235 servers) + 1282 tools captured
2026-12-22 from 25 more real servers over stdio initialize + tools/list only
(300 npm candidates from the remaining v32 pool; 275 failed to initialize and
are recorded in the provenance's failed_attempts). Provenance:
eval/real_tools_v33.provenance.json.

Pinned here: corpus size 36402; disabling every literal gate must not change a
verdict; one v33 first-run hit (a CWE list naming "shell=True") was cleared by a
zero-loss narrowing of auth-url-exec, so no new known FP was needed.
"""

from __future__ import annotations

import json
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
import _corpus_cache  # noqa: E402

REPO = Path(__file__).resolve().parents[1]
_CORPUS = REPO / "eval" / "real_tools_v33.json"
if not _CORPUS.exists():
    import pytest

    pytest.skip(
        "corpus v33 is not checked out: run `python3 scripts/fetch_corpora.py --version 33`",
        allow_module_level=True,
    )
TOOLS = json.loads(_CORPUS.read_text(encoding="utf-8"))


def _rule_sets() -> list[frozenset[str]]:
    return _corpus_cache.rule_sets(33)


def test_corpus_size_and_shape():
    assert len(TOOLS) == 36402
    assert all(t.get("name") for t in TOOLS)


def test_gates_do_not_change_v33_verdicts():
    gated = _corpus_cache.rule_sets(33, gated=True)
    ungated = _corpus_cache.rule_sets(33, gated=False)
    assert gated == ungated


def test_real_tools_v33_only_registered_known_false_positives():
    """v33 adds no known FP; the nineteen from v25..v32 stay."""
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
