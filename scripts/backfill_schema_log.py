#!/usr/bin/env python3
"""Backfill the schema-hash change log from the example tool manifests.

The log format was introduced on 2026-12-11 (radar items 53/83). Existing
examples had no log, so this script writes one `pin` row per tool with
`ts="UNKNOWN_BACKFILL"` — an honest sentinel, not a fabricated scan time.
Running it again produces the same rows (deterministic order and hashes).

Usage:
    python3 scripts/backfill_schema_log.py
    python3 scripts/backfill_schema_log.py --out /tmp/schema_log.jsonl
"""

from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path

REPO = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(REPO))

from guard.schema_log import SCHEMA_LOG_FIELDS, schema_log_entry  # noqa: E402

DEFAULT_OUT = REPO / "reports" / "schema_hash_log.jsonl"


def load_tools(path: Path) -> list[dict]:
    data = json.loads(path.read_text(encoding="utf-8"))
    if isinstance(data, dict):
        tools = data.get("tools", [])
    elif isinstance(data, list):
        tools = data
    else:
        raise ValueError(f"{path}: expected object or array")
    return [tool for tool in tools if isinstance(tool, dict)]


def build_rows(examples_dir: Path, ts: str) -> list[dict]:
    rows: list[dict] = []
    for path in sorted(examples_dir.glob("*_tools.json")):
        for tool in sorted(load_tools(path), key=lambda item: str(item.get("name", ""))):
            rows.append(
                schema_log_entry(
                    tool,
                    source=str(path.relative_to(examples_dir.parent)),
                    ts=ts,
                )
            )
    return rows


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(prog="backfill-schema-log", description=__doc__)
    ap.add_argument("--examples", default=str(REPO / "examples"))
    ap.add_argument("--out", default=str(DEFAULT_OUT))
    ap.add_argument("--ts", default="UNKNOWN_BACKFILL")
    args = ap.parse_args(argv)

    try:
        rows = build_rows(Path(args.examples), args.ts)
    except (OSError, ValueError, json.JSONDecodeError) as exc:
        print(f"NOT_ASSESSED backfill: {type(exc).__name__}: {exc}", file=sys.stderr)
        return 2
    if not rows:
        print("NOT_ASSESSED backfill: no *_tools.json rows found", file=sys.stderr)
        return 2

    out = Path(args.out)
    out.parent.mkdir(parents=True, exist_ok=True)
    out.write_text(
        "\n".join(
            json.dumps(
                {field: row[field] for field in SCHEMA_LOG_FIELDS},
                sort_keys=True,
                ensure_ascii=False,
            )
            for row in rows
        )
        + "\n",
        encoding="utf-8",
    )
    print(f"backfilled {len(rows)} rows -> {out}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
