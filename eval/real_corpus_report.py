"""Real-corpus report: gate invariance, presumed-benign hits, throughput.

Corpus: eval/real_tools_v2.json — 249 tools captured 2026-12-16 from 17 real
MCP servers via stdio tools/list only (no tool invoked; dummy credentials
where startup requires an env var's presence). Provenance and failed
capture attempts: eval/real_tools_v2.provenance.json.

Usage (from repo root):
  python3 eval/real_corpus_report.py              # this checkout
  python3 eval/real_corpus_report.py <old-repo>   # same corpus, old code (A/B)

The corpus always loads from this script's own repo; <old-repo> only changes
which guard/ package is imported, so A/B runs share identical input.
"""
import json
import sys
import time
from pathlib import Path

HERE = Path(__file__).resolve().parent
REPO = HERE.parent
TARGET = Path(sys.argv[1]).resolve() if len(sys.argv) > 1 else REPO
sys.path.insert(0, str(TARGET))

import guard.rules as rules_mod  # noqa: E402
from guard.evasion import normalize_text  # noqa: E402
from guard.rules import scan_text_with  # noqa: E402
from guard.scan import tool_text  # noqa: E402

tools = json.loads((HERE / "real_tools_v3.json").read_text(encoding="utf-8"))
compiled = rules_mod._COMPILED
texts = [tool_text(t) for t in tools]


def verdicts():
    return [frozenset(h["rule"] for h in scan_text_with(compiled, txt)) for txt in texts]


gated = verdicts()

gates = getattr(rules_mod, "_RULE_GATES", {}) or {}
open_count = 0
for txt in texts:
    low = normalize_text(txt)[0].lower()
    for groups in gates.values():
        if all(any(lit in low for lit in group) for group in groups):
            open_count += 1
            break

saved = rules_mod._RULE_GATES if hasattr(rules_mod, "_RULE_GATES") else None
if saved is not None:
    rules_mod._RULE_GATES = {}
try:
    ungated = verdicts()
finally:
    if saved is not None:
        rules_mod._RULE_GATES = saved

diffs = [(tools[i].get("name"), sorted(gated[i]), sorted(ungated[i]))
         for i in range(len(tools)) if gated[i] != ungated[i]]
hits = [(tools[i].get("name"), sorted(gated[i])) for i in range(len(tools)) if gated[i]]

print(f"repo: {TARGET}")
print(f"corpus tools: {len(tools)}")
print(f"gate-invariance diffs: {len(diffs)}")
for d in diffs[:10]:
    print(" DIFF", d)
print(f"presumed-benign hits: {len(hits)}")
for h in hits:
    print(" HIT", h)
print(f"gate-open tools: {open_count}/{len(tools)}")

reps = texts * (20000 // len(texts) + 1)
t0 = time.process_time()
n = 0
for txt in reps:
    scan_text_with(compiled, txt)
    n += 1
cpu = time.process_time() - t0
print(f"throughput: {n} scans in {cpu:.3f} CPU-s = {n / cpu:,.0f} tools/CPU-s")
