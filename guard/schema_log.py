"""Schema-hash change log: pin what the model was told, and record every move.

Item 83 of the 2026-12-11 radar: a drift *alert* without a durable change log
still leaves the reviewer asking "when did this change, and from what". This
module writes one JSONL row per scan so the pin, the previous pin and the
event type are all recoverable after the fact.

Field contract (do not drop a field without bumping SCHEMA_LOG_VERSION):

  ts                  ISO8601 UTC, or "UNKNOWN_BACKFILL" for historical rows
  event               pin | schema_change | digest_change | unchanged
  tool                tool name
  schema_hash         registration hash (name + description + inputSchema)
  prev_schema_hash    previous registration hash, null on first pin
  schema_changed      bool; null when no previous pin is available
  input_schema_hash   narrow hash of inputSchema alone
  digest              full tool digest (legacy rug-pull pin)
  prev_digest         previous full digest, null on first pin
  source              where the scan came from (file name / "scan" / "proxy")

Rows are append-only, same discipline as the audit log in agent-safety-lab.
"""

from __future__ import annotations

import json
from pathlib import Path

from .drift import digest_tool, schema_hash, schema_only_hash

SCHEMA_LOG_VERSION = 1
SCHEMA_LOG_FIELDS = (
    "ts",
    "event",
    "tool",
    "schema_hash",
    "prev_schema_hash",
    "schema_changed",
    "input_schema_hash",
    "digest",
    "prev_digest",
    "source",
)


def _event(
    prev_schema_hash: str | None,
    current_schema_hash: str,
    prev_digest: str | None,
    current_digest: str,
) -> str:
    if prev_schema_hash is None and prev_digest is None:
        return "pin"
    if prev_schema_hash is not None and prev_schema_hash != current_schema_hash:
        return "schema_change"
    if prev_digest is not None and prev_digest != current_digest:
        return "digest_change"
    return "unchanged"


def schema_log_entry(
    tool: dict,
    *,
    prev_schema_hash: str | None = None,
    prev_digest: str | None = None,
    source: str = "scan",
    ts: str = "UNKNOWN_BACKFILL",
) -> dict:
    """Build one log row. The caller supplies the previous pin, if any."""
    current_schema = schema_hash(tool)
    current_digest = digest_tool(tool)
    return {
        "ts": ts,
        "event": _event(prev_schema_hash, current_schema, prev_digest, current_digest),
        "tool": tool.get("name", "?"),
        "schema_hash": current_schema,
        "prev_schema_hash": prev_schema_hash,
        "schema_changed": (
            None if prev_schema_hash is None else prev_schema_hash != current_schema
        ),
        "input_schema_hash": schema_only_hash(tool),
        "digest": current_digest,
        "prev_digest": prev_digest,
        "source": source,
    }


def append_schema_log(path: str | Path, entry: dict) -> dict:
    """Append one row, validating the field contract first (fail-closed)."""
    missing = [field for field in SCHEMA_LOG_FIELDS if field not in entry]
    if missing:
        raise ValueError(f"schema log entry missing fields: {missing}")
    row = {field: entry[field] for field in SCHEMA_LOG_FIELDS}
    target = Path(path)
    target.parent.mkdir(parents=True, exist_ok=True)
    with target.open("a", encoding="utf-8") as fh:
        fh.write(json.dumps(row, sort_keys=True, ensure_ascii=False) + "\n")
    return row


def read_schema_log(path: str | Path) -> list[dict]:
    target = Path(path)
    if not target.exists():
        return []
    return [
        json.loads(line) for line in target.read_text(encoding="utf-8").splitlines() if line.strip()
    ]
