"""Real-corpus v15: 2390 tools from 126 real MCP servers (2026-12-16..18).

eval/real_tools_v15.json = v14 (1861 tools / 116 servers) + 529 tools captured
2026-12-18 from 10 more real servers (aquex-reasonbook 15,
appteck-agent-firewall-mcp 2, augmentev-fabric-verify-mcp 6,
anyforge-mcp-server 482, autonomous-ai-harness-mcp 1, autenai-mcp 1,
adtest-mcp 1, agent-bev-mcp-server 9, arcangel-ai-mcp 9,
llmindset-hf-mcp-server 3) over stdio initialize + tools/list only. Fourteen
candidates failed to initialize and are recorded in the provenance's
failed_attempts. Provenance: eval/real_tools_v15.provenance.json.

Pinned here: corpus size 2390; disabling every literal gate must not change a
verdict; zero presumed-benign tools are flagged (the SAP Fiori known FP from
v14 is flagged as documented there).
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
_CORPUS = REPO / "eval" / "real_tools_v15.json"
if not _CORPUS.exists():
    pytest.skip(
        "corpus v15 is not checked out: run `python3 scripts/fetch_corpora.py --version 15`",
        allow_module_level=True,
    )
TOOLS = json.loads(_CORPUS.read_text(encoding="utf-8"))


def _rule_sets() -> list[frozenset[str]]:
    return _corpus_cache.rule_sets(15)


def test_corpus_size_and_shape():
    assert len(TOOLS) == 2390
    assert all(t.get("name") for t in TOOLS)


def test_gates_do_not_change_v15_verdicts():
    gated = _corpus_cache.rule_sets(15, gated=True)
    ungated = _corpus_cache.rule_sets(15, gated=False)
    assert gated == ungated


def test_real_tools_v15_known_false_positive_only():
    """v15 adds no new hit; the only flag is the v14 SAP Fiori known FP."""
    flagged = {
        TOOLS[i]["name"]: sorted(hits)
        for i, hits in enumerate(_rule_sets())
        if hits
    }
    assert flagged == {"generate_fiori_app_odata": ["call-order-hijack"]}
