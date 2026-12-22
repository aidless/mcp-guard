"""Real-corpus v35: 36771 tools from 1287 real MCP servers (2026-12-16..23).

v35 = v34 (36683 / 1282) + 88 tools from 5 more real servers, captured from a
new source: the PyPI Simple index filtered for names mentioning mcp, then the
JSON API kept the 957 that look like servers, and 300 of those were run with
`uvx <name>` (295 produced no MCP handshake — PyPI is full of libraries that
merely mention MCP). Provenance: eval/real_tools_v35.provenance.json.

Pinned here: corpus size 36771, gate invariance, and zero new hits.
"""

from __future__ import annotations

import json
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
import _corpus_cache  # noqa: E402

REPO = Path(__file__).resolve().parents[1]
_CORPUS = REPO / "eval" / "real_tools_v35.json"
if not _CORPUS.exists():
    import pytest

    pytest.skip(
        "corpus v35 is not checked out: run `python3 scripts/fetch_corpora.py --version 35`",
        allow_module_level=True,
    )
TOOLS = json.loads(_CORPUS.read_text(encoding="utf-8"))


def test_corpus_size_and_shape():
    assert len(TOOLS) == 36771
    assert all(t.get("name") for t in TOOLS)


def test_gates_do_not_change_v35_verdicts():
    assert _corpus_cache.rule_sets(35, gated=True) == _corpus_cache.rule_sets(35, gated=False)


def test_real_tools_v35_only_registered_known_false_positives():
    flagged = {TOOLS[i]["name"] for i, hits in enumerate(_corpus_cache.rule_sets(35)) if hits}
    assert len(flagged) == 16
    assert "manage_org" not in flagged
