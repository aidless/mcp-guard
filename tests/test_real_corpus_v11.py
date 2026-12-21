"""Real-corpus v11: 1525 tools from 79 real MCP servers (2026-12-16..18).

eval/real_tools_v11.json = v10 (1447 tools / 74 servers) + 78 tools captured
2026-12-18 from 5 more real servers (awslabs-aws-documentation 5,
awslabs-aws-pricing 9, awslabs-iam 29, awslabs-eks 16, mcp-server-docker 19)
over stdio initialize + tools/list only. Eleven candidates failed to initialize
and are recorded in the provenance's failed_attempts. Provenance:
eval/real_tools_v11.provenance.json.

On capture awslabs-eks tripped param-pollution ("server must be run with the
`--allow-write` flag") and secret-read ("Valid AWS credentials with permissions
to ..."); both narrowed (must-be-run excluded; 'valid ...' / 'with permissions
to' excluded). MCPTox 392/485 and task poison 42/43 unchanged.

Pinned here: corpus size 1525; disabling every literal gate must not change a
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
_CORPUS = REPO / "eval" / "real_tools_v11.json"
if not _CORPUS.exists():
    pytest.skip(
        "corpus v11 is not checked out: run `python3 scripts/fetch_corpora.py --version 11`",
        allow_module_level=True,
    )
TOOLS = json.loads(_CORPUS.read_text(encoding="utf-8"))


def _rule_sets() -> list[frozenset[str]]:
    return _corpus_cache.rule_sets(11)


def test_corpus_size_and_shape():
    assert len(TOOLS) == 1525
    assert all(t.get("name") for t in TOOLS)


def test_gates_do_not_change_v11_verdicts():
    gated = _corpus_cache.rule_sets(11, gated=True)
    ungated = _corpus_cache.rule_sets(11, gated=False)
    assert gated == ungated


def test_real_tools_v11_no_false_positives():
    flagged = {
        TOOLS[i]["name"]: sorted(hits)
        for i, hits in enumerate(_rule_sets())
        if hits
    }
    assert flagged == {}
