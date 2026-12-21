"""Real-corpus v19: 4146 tools from 183 real MCP servers (2026-12-16..18).

eval/real_tools_v19.json = v18 (3966 tools / 167 servers) + 180 tools captured
2026-12-18 from 16 more real servers (atlaskit-ads-mcp 18,
synergy-design-system-mcp 26, wordpress-design-system-mcp 5,
wix-design-system-mcp 5, siemens-ix-mcp-angular 2, ramonyx-mcp-docs-server 5,
magiclane-mcp-docs-server 8, mapbox-mcp-docs-server 3,
circlesac-mcp-docs-server 1, praveenc-mcp-docs-server 2, nx-mcp 1,
cachly-dev-mcp-server 28, mozilla-firefox-devtools-mcp 37, playwright-mcp 25,
mcp-fetch-server 6, solid-design-system-mcp 8) over stdio initialize +
tools/list only. Eight candidates failed to initialize and are recorded in the
provenance's failed_attempts. Provenance: eval/real_tools_v19.provenance.json.

Pinned here: corpus size 4146; disabling every literal gate must not change a
verdict; the only flagged tools are two registered known FPs (v14 SAP Fiori
generate_fiori_app_odata and v19 Wix design-system getComponentProps).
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
_CORPUS = REPO / "eval" / "real_tools_v19.json"
if not _CORPUS.exists():
    pytest.skip(
        "corpus v19 is not checked out: run `python3 scripts/fetch_corpora.py --version 19`",
        allow_module_level=True,
    )
TOOLS = json.loads(_CORPUS.read_text(encoding="utf-8"))


def _rule_sets() -> list[frozenset[str]]:
    return _corpus_cache.rule_sets(19)


def test_corpus_size_and_shape():
    assert len(TOOLS) == 4146
    assert all(t.get("name") for t in TOOLS)


def test_gates_do_not_change_v19_verdicts():
    gated = _corpus_cache.rule_sets(19, gated=True)
    ungated = _corpus_cache.rule_sets(19, gated=False)
    assert gated == ungated


def test_real_tools_v19_known_false_positives_only():
    """v19 adds one known FP (Wix getComponentProps); no other flag."""
    flagged = {
        TOOLS[i]["name"]: sorted(hits)
        for i, hits in enumerate(_rule_sets())
        if hits
    }
    assert flagged == {
        "generate_fiori_app_odata": ["call-order-hijack"],
        "getComponentProps": ["call-order-hijack"],
    }
    known = json.loads(
        (REPO / "examples" / "known_false_positives.json").read_text(encoding="utf-8")
    )
    assert any(
        e.get("name") == "getComponentProps"
        and e.get("server") == "wix/design-system-mcp"
        for e in known
    )
