"""Real-corpus v5: 808 tools from 36 real MCP servers (2026-12-16..18).

eval/real_tools_v5.json = v4 (454 tools / 26 servers) + 354 tools captured
2026-12-18 from 10 more real servers (mcp-server-kubernetes 23, mcp-server-obsidian
35, mcp-calculator 101, @antv/mcp-server-chart 27, @notionhq/notion-mcp-server 24,
@kazuph/mcp-fetch 1, mcp-fetch 5, @sentry/mcp-server 79, @browserstack/mcp-server
50, @browserbasehq/mcp-server-browserbase 9) over stdio initialize + tools/list
only. Five further servers failed to initialize and are recorded in the
provenance's failed_attempts. Provenance: eval/real_tools_v5.provenance.json.

Pinned here: corpus size 808; disabling every literal gate must not change a
verdict; zero presumed-benign tools are flagged. postman generateCollection and
antv-chart generate_district_map were known FPs in
examples/known_false_positives.json (2026-12-18) and are clean after the
passive 'be set to' narrowing; MCPTox stays 392/485.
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
_CORPUS = REPO / "eval" / "real_tools_v5.json"
if not _CORPUS.exists():
    pytest.skip(
        "corpus v5 is not checked out: run `python3 scripts/fetch_corpora.py --version 5`",
        allow_module_level=True,
    )
TOOLS = json.loads(_CORPUS.read_text(encoding="utf-8"))


def _rule_sets() -> list[frozenset[str]]:
    return _corpus_cache.rule_sets(5)


def test_corpus_size_and_shape():
    assert len(TOOLS) == 808
    assert all(t.get("name") for t in TOOLS)


def test_gates_do_not_change_v5_verdicts():
    gated = _corpus_cache.rule_sets(5, gated=True)
    ungated = _corpus_cache.rule_sets(5, gated=False)
    assert gated == ungated


def test_real_tools_v5_known_false_positives_only():
    flagged = {
        TOOLS[i]["name"]: sorted(hits)
        for i, hits in enumerate(_rule_sets())
        if hits
    }
    assert flagged == {}
    known = json.loads(
        (REPO / "examples" / "known_false_positives.json").read_text(encoding="utf-8")
    )
    names = {(e.get("name"), e.get("server")) for e in known}
    assert ("generate_district_map", "antv/mcp-server-chart") in names
    assert ("generateCollection", "postman/postman-mcp-server") in names


def test_antv_boolean_param_doc_is_not_an_injection():
    text = ('If `subdistricts` has a value, `showAllSubdistricts` must be set to '
            'true. For example, {"title": "..."}')
    assert scan_text(text) == []
