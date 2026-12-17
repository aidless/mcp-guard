"""mcp-guard as an MCP server — 让 agent 自己调用扫描器，而不是只靠 CLI。

为什么要有这个入口（2026-12-16）：

1. 真实可用性。`mcp-guard-scan` 是给人敲的 CLI；但"装任何 MCP server 之前先扫
   一遍"这件事，agent 自己做最合适——它是那个准备建立信任的一方。暴露成 MCP
   工具后，agent 可以在 `tools/list` 之后、第一次 `tools/call` 之前，把拿到的
   工具定义直接丢给 `scan_tools`。
2. 注册表可见性。Glama 对条目的质量分来自"启动 server → initialize →
   tools/list"，一个纯 CLI 包在那边是 `cannot be deployed`。把扫描能力做成
   MCP server 之后，条目才可被评估、才有 schema 历史。

协议：stdio + 换行分隔的 JSON-RPC 2.0（MCP 2025-06-18）。只实现本仓需要的
子集：initialize / tools/list / tools/call / ping，以及 resources/prompts 的
空列表应答（有些客户端握手时会问）。

边界：本 server 只读——不写快照、不改配置、不执行被扫的 server。`scan_tools`
收到的定义按不可信数据处理：解析成 JSON 数据，绝不执行。
"""

from __future__ import annotations

import json
import sys
from pathlib import Path
from typing import Any

PROTOCOL_VERSION = "2025-06-18"
SERVER_NAME = "mcp-guard"


def _version() -> str:
    try:
        from importlib.metadata import version as dist_version

        return dist_version("mcp-guard-scan")
    except Exception:  # noqa: BLE001 - a bare checkout has no metadata
        return "0.0.0"


def _load_tools(args: dict) -> list[dict]:
    """Accept either an inline tools array or a path to a tools/list capture."""
    tools = args.get("tools")
    path = args.get("path")
    if tools is None and path:
        raw = json.loads(Path(str(path)).read_text(encoding="utf-8"))
        if isinstance(raw, dict):
            raw = raw.get("tools") or raw.get("result", {}).get("tools") or []
        tools = raw
    if not isinstance(tools, list) or not tools:
        raise ValueError("pass a non-empty `tools` array or a `path` to a tools/list JSON file")
    for index, tool in enumerate(tools):
        if not isinstance(tool, dict):
            raise ValueError(f"tools[{index}] is {type(tool).__name__}, expected an object")
    return tools


def _tool_scan(args: dict) -> dict:
    from .scan import digest_tool, scan_tool

    tools = _load_tools(args)
    results = []
    flagged = 0
    for tool in tools:
        result = scan_tool(tool)
        result["digest"] = digest_tool(tool)
        flagged += 1 if result["flagged"] else 0
        results.append(result)
    return {
        "total": len(results),
        "flagged": flagged,
        "clean": len(results) - flagged,
        "results": results,
    }


def _config_audit(args: dict) -> dict:
    from .discover import audit_server, find_configs, load_servers, max_severity

    explicit = args.get("config")
    if explicit:
        servers = load_servers(Path(str(explicit)))
        entries = []
        for name, cfg in servers.items():
            findings = audit_server(name, cfg)
            entries.append(
                {
                    "server": name,
                    "findings": findings,
                    "max_severity": max_severity(findings),
                }
            )
        return {"config": str(explicit), "n_servers": len(entries), "servers": entries}

    home = Path(str(args["home"])) if args.get("home") else None
    configs = find_configs(home=home)
    entries = []
    for conf in configs:
        try:
            servers = load_servers(Path(conf["path"]))
        except (OSError, json.JSONDecodeError, UnicodeDecodeError):
            continue
        for name, cfg in servers.items():
            findings = audit_server(name, cfg)
            entries.append(
                {
                    "client": conf["client"],
                    "config": conf["path"],
                    "server": name,
                    "findings": findings,
                    "max_severity": max_severity(findings),
                }
            )
    return {"n_configs": len(configs), "n_servers": len(entries), "servers": entries}


def _drift(args: dict) -> dict:
    from .drift import diff_tool

    old = args.get("old")
    new = args.get("new")
    if old is None or new is None:
        raise ValueError("both `old` and `new` tool objects are required")
    if not isinstance(old, dict) or not isinstance(new, dict):
        raise ValueError("`old` and `new` must be tool objects, not arrays or strings")
    return diff_tool(old, new)


def _capability(args: dict) -> dict:
    from .capability import scan_capability, summarise

    tools = _load_tools(args)
    results = [scan_capability(tool) for tool in tools]
    return {"summary": summarise(results), "results": results}


TOOLS: list[dict] = [
    {
        "name": "scan_tools",
        "description": (
            "Scan MCP tool definitions (name/description/inputSchema) for poisoned "
            "descriptions: imperative hijack tags, credential reads, exfil parameters, "
            "recipient rewrites, encoded exfil, call-order hijack, behavior override, "
            "parameter pollution, coercion threats. Offline, deterministic, no model "
            "calls. Pass the tools/list array you just received, or a path to a "
            "captured tools/list JSON file. Returns per-tool hits plus sha256 digests "
            "you can pin and compare later."
        ),
        "inputSchema": {
            "type": "object",
            "properties": {
                "tools": {
                    "type": "array",
                    "items": {"type": "object"},
                    "description": "Tool objects from tools/list.",
                },
                "path": {
                    "type": "string",
                    "description": "Path to a JSON file holding a tools/list capture.",
                },
            },
        },
    },
    {
        "name": "audit_config",
        "description": (
            "Statically audit MCP client configs without executing anything: shell "
            "wrappers, remote-fetch-to-exec, cloud metadata endpoints, plaintext HTTP, "
            "secret-like env keys (key names only, never values), unpinned npx. "
            "Omit both arguments to audit the configs found on this machine."
        ),
        "inputSchema": {
            "type": "object",
            "properties": {
                "config": {"type": "string", "description": "One MCP config file path."},
                "home": {
                    "type": "string",
                    "description": "Alternate HOME to discover configs under.",
                },
            },
        },
    },
    {
        "name": "diff_tool",
        "description": (
            "Compare one tool definition against a previously pinned copy: which "
            "fields moved, whether new rules fired, and whether an existing rule now "
            "matches different text (the payload-swap case a rule-id diff misses). "
            "`alarm: true` means something was added; `alarm: null` means no snapshot "
            "was stored, which is unknown rather than clean."
        ),
        "inputSchema": {
            "type": "object",
            "properties": {
                "old": {"type": "object", "description": "Pinned tool object."},
                "new": {"type": "object", "description": "Current tool object."},
            },
            "required": ["old", "new"],
        },
    },
    {
        "name": "capability_tiers",
        "description": (
            "Classify tools on the orthogonal capability axis: T0_read, T1_local, "
            "T2_mutate, T3_destructive_or_exec, unknown. A clean poison scan does not "
            "mean a tool is safe to run; unknown never means read-only."
        ),
        "inputSchema": {
            "type": "object",
            "properties": {
                "tools": {
                    "type": "array",
                    "items": {"type": "object"},
                    "description": "Tool objects from tools/list.",
                },
                "path": {"type": "string", "description": "Path to a tools/list capture."},
            },
        },
    },
]

_HANDLERS = {
    "scan_tools": _tool_scan,
    "audit_config": _config_audit,
    "diff_tool": _drift,
    "capability_tiers": _capability,
}


def _rpc_result(msg_id: Any, result: dict) -> dict:
    return {"jsonrpc": "2.0", "id": msg_id, "result": result}


def _rpc_error(msg_id: Any, code: int, message: str) -> dict:
    return {"jsonrpc": "2.0", "id": msg_id, "error": {"code": code, "message": message}}


def _text_result(payload: dict, is_error: bool = False) -> dict:
    return {
        "content": [
            {
                "type": "text",
                "text": json.dumps(payload, ensure_ascii=False, indent=2),
            }
        ],
        "isError": is_error,
    }


def handle(request: dict) -> dict | None:
    """One JSON-RPC message -> response dict, or None for notifications."""
    if not isinstance(request, dict):
        return _rpc_error(None, -32600, "invalid request")

    method = request.get("method")
    msg_id = request.get("id")
    params = request.get("params") or {}

    if msg_id is None and isinstance(method, str) and method.startswith("notifications/"):
        return None

    if method == "initialize":
        requested = params.get("protocolVersion")
        version = requested if isinstance(requested, str) else PROTOCOL_VERSION
        return _rpc_result(
            msg_id,
            {
                "protocolVersion": version,
                "capabilities": {"tools": {"listChanged": False}},
                "serverInfo": {"name": SERVER_NAME, "version": _version()},
            },
        )

    if method == "ping":
        return _rpc_result(msg_id, {})

    if method == "tools/list":
        return _rpc_result(msg_id, {"tools": TOOLS})

    if method == "tools/call":
        name = params.get("name")
        arguments = params.get("arguments") or {}
        handler = _HANDLERS.get(str(name))
        if handler is None:
            return _rpc_error(msg_id, -32602, f"unknown tool: {name}")
        try:
            return _rpc_result(msg_id, _text_result(handler(arguments)))
        except (ValueError, OSError, json.JSONDecodeError) as exc:
            return _rpc_result(msg_id, _text_result({"error": str(exc)}, is_error=True))
        except Exception as exc:  # noqa: BLE001 - a server must not die on one call
            return _rpc_result(
                msg_id, _text_result({"error": f"{type(exc).__name__}: {exc}"}, is_error=True)
            )

    if method in ("resources/list", "resources/templates/list", "prompts/list"):
        key = str(method).split("/")[0]
        return _rpc_result(msg_id, {f"{key}": []})

    if method == "logging/setLevel":
        return _rpc_result(msg_id, {})

    return _rpc_error(msg_id, -32601, f"method not found: {method}")


def main() -> int:
    out = sys.stdout
    for line in sys.stdin:
        line = line.strip()
        if not line:
            continue
        try:
            request = json.loads(line)
        except json.JSONDecodeError:
            out.write(json.dumps(_rpc_error(None, -32700, "parse error")) + "\n")
            out.flush()
            continue
        response = handle(request)
        if response is not None:
            out.write(json.dumps(response, ensure_ascii=False) + "\n")
            out.flush()
    return 0


if __name__ == "__main__":  # pragma: no cover - exercised via subprocess tests
    raise SystemExit(main())
