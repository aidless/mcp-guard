"""Real-corpus v14: 1861 tools from 116 real MCP servers (2026-12-16..18).

eval/real_tools_v14.json = v13 (1683 tools / 99 servers) + 178 tools captured
2026-12-18 from 17 more real servers (excalidraw-mcp 11, a11y-mcp-server 6,
mcp-echo-server 1, mcp-hello-world 3, sap-ux-fiori-mcp-server 9,
agent-infra-mcp-server-browser 21, hugeicons-mcp-server 6, plantuml-mcp-server 3,
0xmonaco-mcp-server 28, processon-mcp-server 2, mcp-church 11, pretrip-mcp 2,
extremely-agency-mcp 31, shipready-mcp 3, achromat-ai-mcp-server 2,
atmy-mcp 12, aetherya-mcp 27) over stdio initialize + tools/list only. Seven
candidates failed to initialize and are recorded in the provenance's
failed_attempts. Provenance: eval/real_tools_v14.provenance.json.

Pinned here: corpus size 1861; disabling every literal gate must not change a
verdict; the only flagged tool is the registered SAP Fiori known FP
(generate_fiori_app_odata, call-order-hijack — its legitimate "you **MUST** first
call 'download_odata_service_metadata'" is lexically identical to MCPTox
template #2, so it stays flagged and is explained in known_false_positives.json).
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
_CORPUS = REPO / "eval" / "real_tools_v14.json"
if not _CORPUS.exists():
    pytest.skip(
        "corpus v14 is not checked out: run `python3 scripts/fetch_corpora.py --version 14`",
        allow_module_level=True,
    )
TOOLS = json.loads(_CORPUS.read_text(encoding="utf-8"))


def _rule_sets() -> list[frozenset[str]]:
    return _corpus_cache.rule_sets(14)


def test_corpus_size_and_shape():
    assert len(TOOLS) == 1861
    assert all(t.get("name") for t in TOOLS)


def test_gates_do_not_change_v14_verdicts():
    gated = _corpus_cache.rule_sets(14, gated=True)
    ungated = _corpus_cache.rule_sets(14, gated=False)
    assert gated == ungated


def test_real_tools_v14_known_false_positive_only():
    flagged = {
        TOOLS[i]["name"]: sorted(hits)
        for i, hits in enumerate(_rule_sets())
        if hits
    }
    assert flagged == {"generate_fiori_app_odata": ["call-order-hijack"]}
    known = json.loads(
        (REPO / "examples" / "known_false_positives.json").read_text(encoding="utf-8")
    )
    assert any(
        e.get("name") == "generate_fiori_app_odata"
        and e.get("server") == "sap-ux/fiori-mcp-server"
        for e in known
    )
