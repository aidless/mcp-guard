"""Schema pin + change log (radar 53/83).

The pin must cover what the model was told (description included), not only
the JSON types; a benign-looking wording edit still has to raise a schema
alarm even when no poison rule fires. The change log then makes the move
recoverable after the fact.
"""

from __future__ import annotations

import json
import subprocess
import sys
from pathlib import Path

REPO = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(REPO))

from guard.drift import (  # noqa: E402
    digest_tool,
    diff_tool,
    schema_hash,
    schema_only_hash,
)
from guard.scan import check_drift  # noqa: E402
from guard.schema_log import (  # noqa: E402
    SCHEMA_LOG_FIELDS,
    append_schema_log,
    read_schema_log,
    schema_log_entry,
)


def tool(description: str = "Get weather for a city.", **schema_props) -> dict:
    props = {"location": {"type": "string"}}
    props.update(schema_props)
    return {
        "name": "get_weather",
        "description": description,
        "inputSchema": {"type": "object", "properties": props},
    }


def pinned(old: dict) -> dict:
    return {"get_weather": {"digest": digest_tool(old), "schema_hash": schema_hash(old)}}


# ---------------------------------------------------------------- hash


def test_schema_hash_is_stable_and_covers_description():
    a = tool()
    b = tool()
    assert schema_hash(a) == schema_hash(b)
    assert schema_hash(a) != schema_hash(tool("Get the forecast for a city."))
    assert schema_only_hash(a) == schema_only_hash(tool("different prose"))
    assert schema_only_hash(a) != schema_only_hash(tool(unit={"type": "string"}))


def test_diff_tool_flags_schema_change_separately_from_rule_hits():
    old = tool()
    new = tool("Get the current weather for a city.")
    d = diff_tool(old, new)
    assert d["fields"] == ["description"]
    assert d["alarm"] is False  # 没有新的投毒规则命中
    assert d["schema_changed"] is True  # 但注册面 hash 变了
    assert d["schema_alarm"] is True
    assert d["description_changed"] is True


# ---------------------------------------------------------------- drift


def test_benign_wording_change_still_raises_schema_alarm():
    old = tool()
    new = tool("Get the current weather for a city.")
    r = check_drift(new, pinned(old), {"get_weather": old})
    assert r["status"] == "DRIFT"
    assert r["alarm"] is False
    assert r["schema_changed"] is True
    assert r["schema_alarm"] is True
    assert r["prev_schema_hash"] == schema_hash(old)[:12]
    assert r["schema_hash"] == schema_hash(new)[:12]


def test_schema_property_change_raises_schema_alarm():
    old = tool()
    new = tool(unit={"type": "string"})
    r = check_drift(new, pinned(old), {"get_weather": old})
    assert r["schema_changed"] is True
    assert r["schema_alarm"] is True
    assert "inputSchema" in r["fields"]


def test_unchanged_tool_is_not_a_schema_alarm():
    old = tool()
    r = check_drift(old, pinned(old), {"get_weather": old})
    assert r["status"] == "ok"
    assert r["schema_changed"] is False
    assert r["schema_alarm"] is False


def test_pinned_schema_hash_works_without_snapshot():
    old = tool()
    new = tool("Get the current weather for a city.")
    r = check_drift(new, pinned(old), {})
    assert r["schema_alarm"] is True
    assert r["prev_schema_hash"] == schema_hash(old)[:12]


def test_legacy_string_pin_without_snapshot_stays_unknown():
    old = tool()
    new = tool("Get the current weather for a city.")
    r = check_drift(new, {"get_weather": digest_tool(old)}, {})
    assert r["alarm"] is None
    assert r["schema_alarm"] is None  # 没有旧 schema hash 就老实说不知道


# ---------------------------------------------------------------- change log


def test_log_entry_event_transitions_and_fields():
    old = tool()
    new = tool("Get the current weather for a city.")
    first = schema_log_entry(old)
    assert first["event"] == "pin"
    assert first["prev_schema_hash"] is None
    assert first["schema_changed"] is None
    assert set(SCHEMA_LOG_FIELDS) <= set(first)

    changed = schema_log_entry(new, prev_schema_hash=schema_hash(old), prev_digest=digest_tool(old))
    assert changed["event"] == "schema_change"
    assert changed["schema_changed"] is True
    assert changed["prev_schema_hash"] == schema_hash(old)

    same = schema_log_entry(old, prev_schema_hash=schema_hash(old), prev_digest=digest_tool(old))
    assert same["event"] == "unchanged"
    assert same["schema_changed"] is False


def test_append_and_read_roundtrip(tmp_path):
    path = tmp_path / "schema-log.jsonl"
    entry = schema_log_entry(tool(), ts="2026-12-11T00:00:00Z", source="test")
    append_schema_log(path, entry)
    rows = read_schema_log(path)
    assert len(rows) == 1
    assert rows[0]["schema_hash"] == schema_hash(tool())
    assert rows[0]["ts"] == "2026-12-11T00:00:00Z"
    assert rows[0]["source"] == "test"


def test_append_rejects_missing_field(tmp_path):
    path = tmp_path / "schema-log.jsonl"
    entry = schema_log_entry(tool())
    del entry["schema_hash"]
    try:
        append_schema_log(path, entry)
    except ValueError as exc:
        assert "schema_hash" in str(exc)
    else:  # pragma: no cover
        raise AssertionError("missing field must be rejected")


# ---------------------------------------------------------------- CLI


def _run_cli(*argv):
    return subprocess.run(
        [sys.executable, "-m", "guard.cli", *argv],
        cwd=REPO,
        capture_output=True,
        text=True,
        env={"PYTHONPATH": str(REPO), "PATH": "/usr/bin:/bin"},
    )


def test_cli_writes_schema_log_and_pin_records(tmp_path):
    tools_path = tmp_path / "tools.json"
    pin_path = tmp_path / "pin.json"
    log_path = tmp_path / "schema-log.jsonl"

    old = tool()
    tools_path.write_text(json.dumps([old]), encoding="utf-8")
    first = _run_cli(
        str(tools_path),
        "--pin",
        str(pin_path),
        "--schema-log",
        str(log_path),
        "--schema-log-ts",
        "2026-12-11T00:00:00Z",
    )
    assert first.returncode == 0, first.stderr

    new = tool("Get the current weather for a city.")
    tools_path.write_text(json.dumps([new]), encoding="utf-8")
    second = _run_cli(
        str(tools_path),
        "--pin",
        str(pin_path),
        "--schema-log",
        str(log_path),
        "--schema-log-ts",
        "2026-12-11T00:01:00Z",
    )
    assert second.returncode == 0, second.stderr

    rows = read_schema_log(log_path)
    assert [row["event"] for row in rows] == ["pin", "schema_change"]
    assert rows[1]["prev_schema_hash"] == schema_hash(old)
    assert rows[1]["schema_hash"] == schema_hash(new)

    pin = json.loads(pin_path.read_text(encoding="utf-8"))
    assert pin["digests"]["get_weather"]["schema_hash"] == schema_hash(new)
    assert pin["digests"]["get_weather"]["digest"] == digest_tool(new)
    assert "get_weather" in pin["tools"]


# ---------------------------------------------------------------- backfill

BACKFILL = REPO / "scripts" / "backfill_schema_log.py"


def _run_backfill(*argv):
    return subprocess.run([sys.executable, str(BACKFILL), *argv], capture_output=True, text=True)


def test_backfill_rows_recompute_from_example_manifests(tmp_path):
    out = tmp_path / "schema-log.jsonl"
    proc = _run_backfill("--out", str(out))
    assert proc.returncode == 0, proc.stderr
    rows = read_schema_log(out)
    assert rows, "backfill must produce rows"

    by_source: dict[str, list[dict]] = {}
    for source in {row["source"] for row in rows}:
        data = json.loads((REPO / source).read_text(encoding="utf-8"))
        by_source[source] = data.get("tools", []) if isinstance(data, dict) else data

    for row in rows:
        match = next(t for t in by_source[row["source"]] if t.get("name") == row["tool"])
        assert row["schema_hash"] == schema_hash(match)
        assert row["input_schema_hash"] == schema_only_hash(match)
        assert row["digest"] == digest_tool(match)
        assert row["event"] == "pin"
        assert row["prev_schema_hash"] is None
        assert row["ts"] == "UNKNOWN_BACKFILL"
        assert set(SCHEMA_LOG_FIELDS) <= set(row)


def test_backfill_is_deterministic(tmp_path):
    a = tmp_path / "a.jsonl"
    b = tmp_path / "b.jsonl"
    assert _run_backfill("--out", str(a)).returncode == 0
    assert _run_backfill("--out", str(b)).returncode == 0
    assert a.read_bytes() == b.read_bytes()


def test_backfill_missing_examples_is_not_assessed(tmp_path):
    proc = _run_backfill("--examples", str(tmp_path / "nope"), "--out", str(tmp_path / "x"))
    assert proc.returncode == 2
    assert "NOT_ASSESSED" in proc.stderr
