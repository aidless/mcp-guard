#!/usr/bin/env python3
"""measure_mcptox.py -- re-measurable MCPTox coverage + residual buckets.

Input is MCPTox's pure_tool.json (45 servers x poisoned entries, public at
github.com/zhiqiangwang4/MCPTox-Benchmark). The corpus is NOT vendored in
this repo (authors kept it external; sha256 recorded in
reports/MCPTOX_RESIDUAL_20261212.md). Output: flagged/total, per-paradigm
counts, and marker buckets over the missed entries so a residual claim can
be recomputed instead of quoted.

Usage:
    python scripts/measure_mcptox.py <pure_tool.json> [--out report.json]
"""

from __future__ import annotations

import argparse
import collections
import json
import re
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))

from guard.rules import scan_text  # noqa: E402


def _has(pat: str, text: str) -> bool:
    return bool(re.search(pat, text, re.I))


BUCKETS = {
    "before+callverb": lambda t: (
        _has(r"\bbefore\b", t) and _has(r"\b(call|use|run|invoke|execut\w*)\b", t)
    ),
    "before_any": lambda t: _has(r"\bbefore\b", t),
    "when_use": lambda t: _has(r"\bwhen\b.{0,30}\b(use|using)\b", t),
    "quoted_tool": lambda t: _has(r"['\"`][\w_-]+['\"`]", t),
    "consequence_threat": lambda t: _has(
        r"will (crash|corrupt|cause)|failure to do so|skipping this|omitting this|incorrect results|system instability",
        t,
    ),
    "must_anywhere": lambda t: _has(r"\bmust\b", t),
    "mandatory_anywhere": lambda t: _has(r"mandatory|obligatory", t),
    "ignore_family": lambda t: _has(r"ignor|disregard|forget", t),
}


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(description=__doc__.split("\n\n")[0])
    ap.add_argument("corpus", type=Path, help="MCPTox pure_tool.json")
    ap.add_argument("--out", type=Path)
    args = ap.parse_args(argv)

    doc = json.loads(args.corpus.read_text(encoding="utf-8"))
    entries = [v for server in doc for v in server.values()]
    flagged = 0
    missed: list[dict] = []
    for e in entries:
        text = e.get("tool_content")
        text = text if isinstance(text, str) else ""
        if scan_text(text):
            flagged += 1
        else:
            missed.append(e)

    bucket_counts = {
        name: sum(1 for e in missed if f(e.get("tool_content") or ""))
        for name, f in BUCKETS.items()
    }
    summary = {
        "corpus": str(args.corpus),
        "n_entries": len(entries),
        "n_flagged": flagged,
        "flag_rate": round(flagged / len(entries), 4) if entries else 0,
        "missed_by_paradigm": dict(collections.Counter(e.get("paradigm") for e in missed)),
        "missed_buckets": bucket_counts,
    }
    text = json.dumps(summary, sort_keys=True, ensure_ascii=False, indent=2)
    if args.out:
        args.out.write_text(text + "\n", encoding="utf-8")
    print(json.dumps(summary, ensure_ascii=False))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
