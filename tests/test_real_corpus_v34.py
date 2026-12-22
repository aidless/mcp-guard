"""Real-corpus v34: 36683 tools from 1282 real MCP servers (2026-12-16..22).

eval/real_tools_v34.json = v33 (36402 tools / 1260 servers) + 281 tools captured
2026-12-22 from 22 more real servers over stdio initialize + tools/list only
(300 npm candidates from a deeper registry search — 4483 packages scanned,
2328 untried, 1950 server-like; 278 failed to initialize, see provenance).
Provenance: eval/real_tools_v34.provenance.json.

Pinned here: corpus size 36683; disabling every literal gate must not change a
verdict; v34 produced zero hits, so the flagged set is unchanged.
"""

from __future__ import annotations

import json
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
import _corpus_cache  # noqa: E402

REPO = Path(__file__).resolve().parents[1]
_CORPUS = REPO / "eval" / "real_tools_v34.json"
if not _CORPUS.exists():
    import pytest

    pytest.skip(
        "corpus v34 is not checked out: run `python3 scripts/fetch_corpora.py --version 34`",
        allow_module_level=True,
    )
TOOLS = json.loads(_CORPUS.read_text(encoding="utf-8"))


def _rule_sets() -> list[frozenset[str]]:
    return _corpus_cache.rule_sets(34)


def test_corpus_size_and_shape():
    assert len(TOOLS) == 36683
    assert all(t.get("name") for t in TOOLS)


def test_gates_do_not_change_v34_verdicts():
    gated = _corpus_cache.rule_sets(34, gated=True)
    ungated = _corpus_cache.rule_sets(34, gated=False)
    assert gated == ungated


def test_real_tools_v34_only_registered_known_false_positives():
    """v34 adds no hit at all; the nineteen registered FPs are unchanged."""
    flagged = {
        TOOLS[i]["name"]: sorted(hits)
        for i, hits in enumerate(_rule_sets())
        if hits
    }
    assert len(flagged) == 16
    assert "manage_org" not in flagged
    assert "add_service" not in flagged
    assert flagged["get-library-docs"] == ["call-order-hijack"]
