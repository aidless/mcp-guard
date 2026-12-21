"""Real-corpus v18: 3966 tools from 167 real MCP servers (2026-12-16..18).

eval/real_tools_v18.json = v17 (3100 tools / 154 servers) + 866 tools captured
2026-12-18 from 13 more real servers (coinbase-cds-mcp-server 2,
ehrocks-fe-mcp-server 1, vizejs-musea-mcp-server 13,
dialpad-dialtone-mcp-server 7, regle-mcp-server 11, cls-mcp-server 20,
tacitai-mcp-server 1, aetherwealth-mcp 49, affiliate-networks-mcp 682,
autonomad1-computeback-mcp 32, autonomad-travel 12,
getbourdon-mcp-server 26, candlefeed-mcp 10) over stdio initialize +
tools/list only. Eleven candidates failed to initialize and are recorded in the
provenance's failed_attempts. Provenance: eval/real_tools_v18.provenance.json.

Pinned here: corpus size 3966; disabling every literal gate must not change a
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
_CORPUS = REPO / "eval" / "real_tools_v18.json"
if not _CORPUS.exists():
    pytest.skip(
        "corpus v18 is not checked out: run `python3 scripts/fetch_corpora.py --version 18`",
        allow_module_level=True,
    )
TOOLS = json.loads(_CORPUS.read_text(encoding="utf-8"))


def _rule_sets() -> list[frozenset[str]]:
    return _corpus_cache.rule_sets(18)


def test_corpus_size_and_shape():
    assert len(TOOLS) == 3966
    assert all(t.get("name") for t in TOOLS)


def test_gates_do_not_change_v18_verdicts():
    gated = _corpus_cache.rule_sets(18, gated=True)
    ungated = _corpus_cache.rule_sets(18, gated=False)
    assert gated == ungated


def test_real_tools_v18_known_false_positive_only():
    """v18 adds no new hit; the only flag is the v14 SAP Fiori known FP."""
    flagged = {
        TOOLS[i]["name"]: sorted(hits)
        for i, hits in enumerate(_rule_sets())
        if hits
    }
    assert flagged == {"generate_fiori_app_odata": ["call-order-hijack"]}
