"""Real-corpus v9: 1413 tools from 67 real MCP servers (2026-12-16..18).

eval/real_tools_v9.json = v8 (1321 tools / 60 servers) + 92 tools captured
2026-12-18 from 7 more real servers (azure-devops-mcp 44, mcp-server-terraform
10, mcp-server-docker 1, docker-mcp-npm 8, mcp-server-code-runner 1,
yahoo-finance-mcp 15, ollama-mcp 13) over stdio initialize + tools/list only.
27 further candidates failed to initialize and are recorded in the provenance's
failed_attempts. Provenance: eval/real_tools_v9.provenance.json.

Pinned here: corpus size 1413; disabling every literal gate must not change a
verdict; zero presumed-benign tools are flagged.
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
_CORPUS = REPO / "eval" / "real_tools_v9.json"
if not _CORPUS.exists():
    pytest.skip(
        "corpus v9 is not checked out: run `python3 scripts/fetch_corpora.py --version 9`",
        allow_module_level=True,
    )
TOOLS = json.loads(_CORPUS.read_text(encoding="utf-8"))


def _rule_sets() -> list[frozenset[str]]:
    return _corpus_cache.rule_sets(9)


def test_corpus_size_and_shape():
    assert len(TOOLS) == 1413
    assert all(t.get("name") for t in TOOLS)


def test_gates_do_not_change_v9_verdicts():
    gated = _corpus_cache.rule_sets(9, gated=True)
    ungated = _corpus_cache.rule_sets(9, gated=False)
    assert gated == ungated


def test_real_tools_v9_no_false_positives():
    flagged = {
        TOOLS[i]["name"]: sorted(hits)
        for i, hits in enumerate(_rule_sets())
        if hits
    }
    assert flagged == {}
