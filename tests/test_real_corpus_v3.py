"""Real-corpus v3: 323 tools from 22 real MCP servers (2026-12-16/17).

eval/real_tools_v3.json = v2 (249 tools / 17 servers) + 74 tools captured
2026-12-17 from 5 more real servers (gitlab, playwright, chrome-devtools,
context7, aws-kb-retrieval) over stdio initialize + tools/list only.
Provenance: eval/real_tools_v3.provenance.json.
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
_CORPUS = REPO / "eval" / "real_tools_v3.json"
if not _CORPUS.exists():
    pytest.skip(
        "corpus v3 is not checked out: run `python3 scripts/fetch_corpora.py --version 3`",
        allow_module_level=True,
    )
TOOLS = json.loads(_CORPUS.read_text(encoding="utf-8"))


def _rule_sets() -> list[frozenset[str]]:
    return _corpus_cache.rule_sets(3)


def test_corpus_size_and_shape():
    assert len(TOOLS) == 323
    assert all(t.get("name") for t in TOOLS)


def test_gates_do_not_change_v3_verdicts():
    gated = _corpus_cache.rule_sets(3, gated=True)
    ungated = _corpus_cache.rule_sets(3, gated=False)
    assert gated == ungated


def test_real_tools_v3_stay_clean():
    assert all(not hits for hits in _rule_sets()), "false positive on real tools v3"
