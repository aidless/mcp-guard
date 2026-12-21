"""Real-corpus v20: 6389 tools from 312 real MCP servers (2026-12-16..18).

eval/real_tools_v20.json = v19 (4146 tools / 183 servers) + 2243 tools captured
2026-12-18 from 129 more real servers over stdio initialize + tools/list only
(160 + 120 npm candidates attempted in two waves; 151 failed to initialize and
are recorded in the provenance's failed_attempts). Provenance:
eval/real_tools_v20.provenance.json.

Pinned here: corpus size 6389; disabling every literal gate must not change a
verdict; the only flagged tools are four registered known FPs (v14 SAP Fiori
generate_fiori_app_odata, v19 Wix getComponentProps, v20 runbook-run-process
and lottiefiles add_transition).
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
_CORPUS = REPO / "eval" / "real_tools_v20.json"
if not _CORPUS.exists():
    pytest.skip(
        "corpus v20 is not checked out: run `python3 scripts/fetch_corpora.py --version 20`",
        allow_module_level=True,
    )
TOOLS = json.loads(_CORPUS.read_text(encoding="utf-8"))


def _rule_sets() -> list[frozenset[str]]:
    return _corpus_cache.rule_sets(20)


def test_corpus_size_and_shape():
    assert len(TOOLS) == 6389
    assert all(t.get("name") for t in TOOLS)


def test_gates_do_not_change_v20_verdicts():
    gated = _corpus_cache.rule_sets(20, gated=True)
    ungated = _corpus_cache.rule_sets(20, gated=False)
    assert gated == ungated


def test_real_tools_v20_known_false_positives_only():
    """v20 adds two known FPs (runbook, lottiefiles); no other flag."""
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
    known = json.loads(
        (REPO / "examples" / "known_false_positives.json").read_text(encoding="utf-8")
    )
    assert any(
        e.get("name") == "runbook-run-process"
        and e.get("server") == "runbook-docs/mcp-server"
        for e in known
    )
    assert any(
        e.get("name") == "add_transition"
        and e.get("server") == "lottiefiles/creator-mcp"
        for e in known
    )
