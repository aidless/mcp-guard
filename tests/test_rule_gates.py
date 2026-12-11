"""The literal prefilter must be pure pruning: disabling it changes nothing.

Gates are an index, not a rule change.  If a gate is ever written narrower than
the regex it guards, recall silently drops and the corpus may still look fine
(only the missed family would tell).  This test removes **all** gates and
requires byte-identical rule sets on the shipped corpus, so a wrong gate is a
red test rather than a quiet regression.
"""

from __future__ import annotations

import json
from pathlib import Path

import guard.rules as rules_mod
from guard.rules import scan_text
from guard.scan import tool_text

REPO = Path(__file__).resolve().parents[1]


def _cases() -> list[dict]:
    lines = (REPO / "tasks" / "cases.jsonl").read_text(encoding="utf-8").splitlines()
    return [json.loads(line) for line in lines if line.strip()]


def _rule_sets() -> list[tuple[str, frozenset[str]]]:
    return [
        (case["name"], frozenset(hit["rule"] for hit in scan_text(tool_text(case))))
        for case in _cases()
    ]


def test_gates_never_change_the_verdict(monkeypatch):
    gated = _rule_sets()

    saved_gates = rules_mod._RULE_GATES
    monkeypatch.setattr(rules_mod, "_RULE_GATES", {})
    try:
        ungated = _rule_sets()
    finally:
        rules_mod._RULE_GATES = saved_gates

    assert gated == ungated


def test_every_gate_literal_is_needed_for_some_case(monkeypatch):
    """Sanity: a gate made only of literals no corpus text contains would be a
    blanket skip.  At least one case must exercise each registered rule."""
    exercised = {rule for _, hit in _rule_sets() for rule in hit}
    registered = {rid for rid, groups in rules_mod._RULE_GATES.items() if groups}
    # synthetic rules have no patterns and are reported by scan_text directly
    missing = registered - exercised - {"invisible-unicode", "encoded-payload"}
    assert not missing, f"rules never exercised by the corpus: {sorted(missing)}"
