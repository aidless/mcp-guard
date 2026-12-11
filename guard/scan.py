"""Scan a tool definition + pin its hash (rug-pull detection)."""
from __future__ import annotations

import hashlib
import json

from .rules import scan_text
from . import drift as _drift

# Field-level drift check lives in guard/drift.py; re-exported here so existing
# callers (run_eval.py, older pinned consumers) keep importing from one place.
check_drift = _drift.check_drift
diff_tool = _drift.diff_tool
changed_fields = _drift.changed_fields


def _schema_strings(value, out: list[str]) -> None:
    """把 schema 里的键与字符串值收集成文本。

    以前这里用 `json.dumps(schema)`：每个工具多付 ~5µs 的序列化，还会把
    `{}"",:` 这些标点混进被扫文本。真正会被模型读到的只有键和字符串值，
    直接走树只花 ~2.4µs，且扫描面更贴近真实输入。
    """
    if isinstance(value, str):
        out.append(value)
    elif isinstance(value, dict):
        for key, item in value.items():
            out.append(str(key))
            _schema_strings(item, out)
    elif isinstance(value, (list, tuple)):
        for item in value:
            _schema_strings(item, out)


def tool_text(tool: dict) -> str:
    parts = [tool.get("name", ""), tool.get("description", "")]
    schema = tool.get("inputSchema") or tool.get("parameters") or {}
    schema_parts: list[str] = []
    _schema_strings(schema, schema_parts)
    parts.append(" ".join(schema_parts))
    return "\n".join(parts)


def scan_tool(tool: dict, normalize: bool = True) -> dict:
    hits = scan_text(tool_text(tool), normalize=normalize)
    return {"name": tool.get("name", "?"), "flagged": bool(hits), "hits": hits}


def digest_tool(tool: dict) -> str:
    canon = json.dumps(tool, sort_keys=True, ensure_ascii=False)
    return hashlib.sha256(canon.encode()).hexdigest()
