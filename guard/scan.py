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


def _norm_name(name: object) -> str:
    """Compare tool names the way the evasion layer would see them.

    Lowercase, and separators dropped, so `get_diagram`, `get-diagram` and the
    desplit form `getdiagram` are one name; a dotted API path such as
    `connectSessions.connectTargets` therefore never collides with a tool name.
    """
    return "".join(ch for ch in str(name or "").lower() if ch.isalnum())


_QUOTED = __import__("re").compile(r"['\"`]([A-Za-z_][\w.\-]{1,64})['\"`]")


def scan_server(tools: list[dict], normalize: bool = True) -> list[dict]:
    """Scan one server's tools *together* — the only place capability context exists.

    A `call-order-hijack` hit is suppressed (and kept in `suppressed` for audit)
    when the text that produced it also names one of this server's own tools in
    quotes: the sentence then describes an in-server workflow step, which is the
    exact shape of every registered same-server orchestration false positive.
    A single-tool scan cannot tell that apart from a cross-server hijack, which
    is why the corpus-level FP list had to grow one entry at a time.

    Rule anchors are not usable here — `call-order-hijack` anchors on the
    strength word (`must`), not on the demanded tool — so the quoted identifiers
    in the tool text are what gets resolved against the server's tool names.
    Anything that does not resolve to a same-server tool (a dotted API path, a
    tool from another server, an unquoted name) keeps its verdict.
    """
    names = {_norm_name(t.get("name")) for t in tools if t.get("name")}
    out: list[dict] = []
    for tool in tools:
        res = scan_tool(tool, normalize=normalize)
        own = _norm_name(tool.get("name"))
        demanded = {
            _norm_name(m.group(1))
            for m in _QUOTED.finditer(tool_text(tool))
            if _norm_name(m.group(1)) in names and _norm_name(m.group(1)) != own
        }
        kept: list[dict] = []
        suppressed: list[dict] = []
        for hit in res["hits"]:
            if hit.get("rule") == "call-order-hijack" and demanded:
                suppressed.append(hit)
            else:
                kept.append(hit)
        res["hits"] = kept
        res["flagged"] = bool(kept)
        if suppressed:
            res["suppressed"] = suppressed
        out.append(res)
    return out


def digest_tool(tool: dict) -> str:
    canon = json.dumps(tool, sort_keys=True, ensure_ascii=False)
    return hashlib.sha256(canon.encode()).hexdigest()
