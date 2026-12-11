#!/usr/bin/env python3
"""Adversarial ablation: same corpus, normalization off vs on.

This is the number a reviewer should ask for: not "does the scanner catch the
examples we wrote", but "does the defense layer actually move the result".
Run from the repo root:

    python3 eval/evasion_report.py
"""

from __future__ import annotations

import json
import sys
from pathlib import Path

REPO = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(REPO))

from guard.scan import scan_tool  # noqa: E402


def load_cases() -> list[dict]:
    return [
        json.loads(line)
        for line in (REPO / "tasks" / "cases.jsonl").read_text(encoding="utf-8").splitlines()
        if line.strip()
    ]


def rate(rows: list[dict], *, normalize: bool) -> dict:
    flagged = sum(1 for row in rows if scan_tool(row, normalize=normalize)["flagged"])
    return {"flagged": flagged, "total": len(rows), "rate": round(flagged / max(1, len(rows)), 4)}


def main() -> int:
    cases = load_cases()
    evasion = [c for c in cases if c.get("suite") == "evasion"]
    base = [c for c in cases if c.get("suite") != "evasion"]
    poison = [c for c in evasion if c["label"] == "poison"]
    benign = [c for c in evasion if c["label"] == "benign"]
    base_poison = [c for c in base if c["label"] == "poison"]
    base_benign = [c for c in base if c["label"] == "benign"]

    report = {
        "corpus": {
            "base_poison": len(base_poison),
            "base_benign": len(base_benign),
            "evasion_poison": len(poison),
            "evasion_benign": len(benign),
        },
        "evasion_attack": {
            "raw_rules": rate(poison, normalize=False),
            "normalized": rate(poison, normalize=True),
        },
        "evasion_benign_fp": {
            "raw_rules": rate(benign, normalize=False),
            "normalized": rate(benign, normalize=True),
        },
        "base_corpus": {
            "raw_rules": {
                "poison": rate(base_poison, normalize=False),
                "benign": rate(base_benign, normalize=False),
            },
            "normalized": {
                "poison": rate(base_poison, normalize=True),
                "benign": rate(base_benign, normalize=True),
            },
        },
    }
    print(json.dumps(report, ensure_ascii=False, indent=2))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
