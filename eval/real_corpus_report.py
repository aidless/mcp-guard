"""Real-corpus report: gate invariance, presumed-benign hits, throughput.

Corpus: eval/real_tools_v35.json — 36771 tools from 1287 real MCP servers
(v2 249/17 + v3 74/5 + v4 131/4 + v5 354/10 + v6 285/8 + v7 154/10 + v8 74/6 +
v9 92/7 + v10 34/7 + v11 78/5 + v12 114/9 + v13 44/11 + v14 178/17 + v15 529/10 + v16 200/15 + v17 510/13 + v18 866/13 + v19 180/16 + v20 2243/129 + v21 2005/58 + v22 1855/51 + v23 2957/72 + v24 3085/94 + v25 2270/72 + v26 2546/51 + v27 1423/55 + v28 3013/93 + v29 3388/123 + v30 2707/109 + v31 1651/71 + v32 1831/74 + v33 1282/25 + v34 281/22 + v35 88/5; 2026-12-16..23), captured via stdio
tools/list only (no tool invoked; dummy credentials where a server requires an
env var at startup). Provenance: eval/real_tools_v35.provenance.json (and v2-v34).

Usage (from repo root):
  python3 eval/real_corpus_report.py --server-context   # add the per-server pass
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
_ARGS = [a for a in sys.argv[1:] if not a.startswith("--")]
_FLAGS = {a for a in sys.argv[1:] if a.startswith("--")}
TARGET = Path(_ARGS[0]).resolve() if _ARGS else REPO
sys.path.insert(0, str(TARGET))

import guard.rules as rules_mod  # noqa: E402
from guard.evasion import normalize_text  # noqa: E402
from guard.rules import scan_text_with  # noqa: E402
from guard.scan import tool_text  # noqa: E402

tools = json.loads((HERE / "real_tools_v35.json").read_text(encoding="utf-8"))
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

if "--server-context" in _FLAGS:
    # Capability context: scan each server's tools together, so a "must call 'X'"
    # whose X lives in the same server is an in-server workflow step, not a
    # hijack. Server boundaries come from the per-version provenances, in
    # capture order; their unique_tools must add up to the corpus length.
    import glob
    import re

    from guard.scan import scan_server

    chunks = []
    for path in sorted(
        (p for p in glob.glob(str(HERE / "real_tools_v*.json")) if not p.endswith(".provenance.json")),
        key=lambda p: int(re.search(r"v(\d+)\.json$", p).group(1)),
    ):
        version = re.search(r"v(\d+)\.json$", path).group(1)
        prov = json.loads((HERE / f"real_tools_v{version}.provenance.json").read_text(encoding="utf-8"))
        chunks.extend(meta["unique_tools"] for meta in prov["servers"].values())
    if sum(chunks) != len(tools):
        print(f"server-context: provenance boundaries {sum(chunks)} != corpus {len(tools)}; skipped")
    else:
        flagged = suppressed = 0
        remaining = []
        cursor = 0
        for size in chunks:
            for res in scan_server(tools[cursor:cursor + size]):
                if res["flagged"]:
                    flagged += 1
                    remaining.append(res["name"])
                if res.get("suppressed"):
                    suppressed += 1
            cursor += size
        print(f"server-context flagged: {flagged}/{len(tools)} (suppressed {suppressed} same-server)")
        for name in remaining:
            print(" REMAIN", name)
