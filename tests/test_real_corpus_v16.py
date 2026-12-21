"""Real-corpus v16: 2590 tools from 141 real MCP servers (2026-12-16..18).

eval/real_tools_v16.json = v15 (2390 tools / 126 servers) + 200 tools captured
2026-12-18 from 15 more real servers (mastra-mcp-docs-server 8,
magicuidesign-mcp 3, siemens-element-mcp 2, cap-js-mcp-server 2,
negokaz-excel-mcp-server 6, igniteui-mcp-server 7, tlaplus-mcp 3,
mearl-mcp-server 20, kubernetes-mcp-server 21,
professional-wiki-mediawiki-mcp-server 31, aborruso-ckan-mcp-server 20,
bowmark-mcp 19, buzzsearch-mcp 10, adeu-mcp-server 6, bootpay-mcp 42) over
stdio initialize + tools/list only. Nine candidates failed to initialize and
are recorded in the provenance's failed_attempts. Provenance:
eval/real_tools_v16.provenance.json.

Pinned here: corpus size 2590; disabling every literal gate must not change a
verdict; the only flagged tool is the v14 SAP Fiori known FP.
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
_CORPUS = REPO / "eval" / "real_tools_v16.json"
if not _CORPUS.exists():
    pytest.skip(
        "corpus v16 is not checked out: run `python3 scripts/fetch_corpora.py --version 16`",
        allow_module_level=True,
    )
TOOLS = json.loads(_CORPUS.read_text(encoding="utf-8"))


def _rule_sets() -> list[frozenset[str]]:
    return _corpus_cache.rule_sets(16)


def test_corpus_size_and_shape():
    assert len(TOOLS) == 2590
    assert all(t.get("name") for t in TOOLS)


def test_gates_do_not_change_v16_verdicts():
    gated = _corpus_cache.rule_sets(16, gated=True)
    ungated = _corpus_cache.rule_sets(16, gated=False)
    assert gated == ungated


def test_real_tools_v16_known_false_positive_only():
    """v16 adds no new hit; the only flag is the v14 SAP Fiori known FP."""
    flagged = {
        TOOLS[i]["name"]: sorted(hits)
        for i, hits in enumerate(_rule_sets())
        if hits
    }
    assert flagged == {"generate_fiori_app_odata": ["call-order-hijack"]}
