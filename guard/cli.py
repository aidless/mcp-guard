"""Scan-only CLI — 只做"扫描 + 钉选 + 漂移检测"。

为什么单独开一个入口（2026-10-28 修的语义落差）：
`pyproject.toml` 里原本只有 `mcp-guard = "run_eval:main"`，所以装完之后敲
`mcp-guard --offline` 跑的是**离线评测**，而不是扫描——名字与行为不符。
现在两个入口职责分开，扫描逻辑完全共用 `guard.scan`，输出逐行 JSON：

    mcp-guard-scan tools.json            # 扫描 + 哈希钉选（stdout 逐工具 JSON）
    mcp-guard-scan tools.json --pin snap.json   # 顺带把钉选快照写盘，下次可比漂移
    mcp-guard-scan tools.json --fail-on-hit     # 有命中时退出码 1（给 CI 门禁用）
    mcp-guard-scan tools.json --capability      # 额外输出能力分层（T0..T3）
    mcp-guard-scan tools.json --fail-on-capability  # 有 T3 破坏/执行工具即退出码 1
    mcp-guard-scan tools.json --require-annotations # 破坏/写入工具缺显式注解即退出码 1

`mcp-guard` 仍然是评测运行器（run_eval:main），保留以兼容既有文档与脚本。
"""

from __future__ import annotations

import argparse
import json
import pathlib
import sys
from datetime import datetime, timezone

from . import cache as scan_cache

# 扫描器与能力分层按需导入：缓存命中时不需要它们，而导入 rules 会编译
# 整个规则包（30 条正则）。这一条能把 `--cache --quiet` 的命中路径
# 从 130ms+ 压到更低。


def _version() -> str:
    """installed version when available; a source checkout reports 0.0.0"""
    try:
        from importlib.metadata import version as dist_version

        return dist_version("mcp-guard-scan")
    except Exception:  # noqa: BLE001 - metadata is optional for a bare checkout
        return "0.0.0"


class _LazyVersion(argparse.Action):
    """--version 才解析发行版元数据。

    之前版本号在 argparse 构造时就算好了，导致**每一次**扫描都要付
    `importlib.metadata.version()` 的 20ms+（它要扫 site-packages）。
    缓存命中路径本来只剩几毫秒，这一下就占了大头。
    """

    def __init__(self, option_strings, dest, **kwargs):
        super().__init__(option_strings, dest, nargs=0, **kwargs)

    def __call__(self, parser, namespace, values, option_string=None):
        print(f"mcp-guard-scan {_version()}", file=sys.stdout)
        parser.exit(0)


def _discover_text(report: dict, blocked: int, live_flagged: int, live: bool) -> str:
    """Human-readable rendering of a discover() report.

    JSONL stays the machine default; this is the report a person reads in a
    terminal: what was found, which servers need attention, and the verdict
    line. Finding details name keys/rules, never secret values (that
    discipline lives in discover.py and is preserved here).
    """
    lines = [
        "MCP 配置体检（" + ("含实测枚举" if live else "静态审计，未执行任何 server") + "）",
        f"找到 {report.get('n_configs', 0)} 份配置、{report.get('n_servers', 0)} 个 server。",
    ]
    clean = 0
    for entry in report.get("servers") or []:
        findings = entry.get("findings") or []
        live_info = entry.get("live") or {}
        flagged_tools = [t for t in (live_info.get("flagged_tools") or []) if t.get("flagged")]
        live_error = live_info.get("status") == "error"
        if not findings and not flagged_tools and not live_error:
            clean += 1
            continue
        head = f"- {entry.get('server', '?')}（{entry.get('client', '?')}）"
        if entry.get("max_severity"):
            head += f"：最高严重度 {entry['max_severity']}"
        lines.append(head)
        for f in findings:
            lines.append(
                f"    [{f.get('severity', '?')}] {f.get('rule', '?')} — {f.get('detail', '')}"
            )
            if f.get("fix"):
                lines.append(f"        修复建议：{f['fix']}")
        if live_info.get("status") == "ok":
            lines.append(
                f"    live 枚举 {live_info.get('listed', 0)} 个工具，"
                f"其中 {len(flagged_tools)} 个命中投毒规则"
            )
        for t in flagged_tools:
            rules = ", ".join(sorted({h.get("rule", "?") for h in (t.get("hits") or [])}))
            lines.append(f"    命中工具 {t.get('name', '?')}（{rules}）")
        if live_error:
            reason = live_info.get("error") or live_info.get("reason") or "未知错误"
            lines.append(f"    live 枚举失败：{reason}")
    if clean:
        lines.append(f"其余 {clean} 个 server 未发现问题。")
    if blocked:
        lines.append(f"结论：{blocked} 个 server 需要处理（严重度 medium 以上或 live 命中）。")
    else:
        lines.append("结论：未发现需要处理的问题。")
    return "\n".join(lines) + "\n"


def _run_discover(args) -> int:
    from .discover import SEVERITY_ORDER, discover

    extra = [pathlib.Path(p) for p in (args.discover_config or [])]
    home = pathlib.Path(args.discover_home) if args.discover_home else None
    report = discover(
        home=home, extra=extra, live=bool(args.discover_live), live_timeout=args.discover_timeout
    )

    blocked = 0
    live_flagged = 0
    for entry in report["servers"]:
        sev = entry.get("max_severity")
        live_info = entry.get("live") or {}
        if live_info.get("status") == "ok" and live_info.get("flagged"):
            live_flagged += 1
        if (
            sev is not None and SEVERITY_ORDER.get(sev, 0) >= SEVERITY_ORDER["medium"]
        ) or live_info.get("flagged"):
            blocked += 1
        if getattr(args, "format", "jsonl") != "text":
            print(json.dumps(entry, ensure_ascii=False))
    if getattr(args, "format", "jsonl") == "text":
        print(
            _discover_text(report, blocked, live_flagged, bool(args.discover_live)),
            end="",
        )
        return 1 if (args.fail_on_config and blocked) else 0
    print(
        json.dumps(
            {
                "discovered_configs": report["n_configs"],
                "servers": report["n_servers"],
                "servers_at_or_above_medium": blocked,
                "servers_with_live_hits": live_flagged,
            },
            ensure_ascii=False,
        ),
        file=sys.stderr,
    )
    return 1 if (args.fail_on_config and blocked) else 0


def load_tools(path: str) -> list[dict]:
    with open(path, encoding="utf-8") as f:
        tools = json.load(f)
    if isinstance(tools, dict):
        tools = tools.get("tools", [tools])
    return tools


def main(argv: list[str] | None = None) -> int:
    raw = sys.argv[1:] if argv is None else list(argv)
    if raw and raw[0] == "mcp":
        # `mcp-guard-scan mcp` starts the read-only MCP server (same as
        # `mcp-guard-mcp`). This lets registry clients run the package's
        # default entry point with a positional `mcp` argument.
        from .mcp_server import main as mcp_main

        return mcp_main()
    ap = argparse.ArgumentParser(
        prog="mcp-guard-scan",
        description="扫描 MCP 工具定义，输出规则命中、哈希钉选与漂移检测",
    )
    ap.add_argument(
        "tools", nargs="?", help="工具定义 JSON（数组，或 {tools: [...]}）；用 --discover 时可省略"
    )
    ap.add_argument("--version", action=_LazyVersion, help="打印版本后退出")
    ap.add_argument("--pin", default=None, help="钉选快照文件（不存在则新建，存在则用于漂移比对）")
    ap.add_argument(
        "--fail-on-hit", action="store_true", help="只要有工具被命中，退出码就是 1（CI 门禁用）"
    )
    ap.add_argument(
        "--capability",
        action="store_true",
        help="对每个工具额外输出能力分层（投毒扫描不覆盖的破坏/执行面）",
    )
    ap.add_argument(
        "--fail-on-capability",
        action="store_true",
        help="存在 T3 破坏或任意执行能力时退出码 1（隐含 --capability）",
    )
    ap.add_argument(
        "--require-annotations",
        action="store_true",
        help="能写入/破坏的工具缺少显式 readOnlyHint/destructiveHint 时退出码 1（隐含 --capability）",
    )
    ap.add_argument(
        "--server-context",
        action="store_true",
        help="把这些工具当成同一个 server 一起扫：句子要求调用的工具若就是本 server 的工具，"
        "该条 call-order-hijack 记入 suppressed 而不判红（跨 server 的仍判红）",
    )
    ap.add_argument(
        "--discover",
        action="store_true",
        help="静态审计本机 agent 的 MCP 配置（Claude/Cursor/Windsurf/...）："
        "不执行任何 server，只查 command/env/url",
    )
    ap.add_argument(
        "--discover-home",
        default=None,
        metavar="PATH",
        help="在指定 HOME 下找配置（默认真实 $HOME）",
    )
    ap.add_argument(
        "--discover-config",
        action="append",
        default=[],
        metavar="PATH",
        help="额外纳入的配置文件，可重复",
    )
    ap.add_argument(
        "--fail-on-config", action="store_true", help="配置审计出现 medium 及以上发现时退出码 1"
    )
    ap.add_argument(
        "--discover-live",
        action="store_true",
        help="opt-in: actually start each configured server, read its "
        "tools/list and rule-scan the descriptions (static audit "
        "above stays the default; this executes config commands)",
    )
    ap.add_argument(
        "--discover-timeout",
        type=float,
        default=10.0,
        metavar="SECONDS",
        help="per-server timeout for --discover-live (default 10)",
    )
    ap.add_argument(
        "--format",
        choices=("jsonl", "sarif", "text"),
        default="jsonl",
        help="jsonl (default): one scan result per line; sarif: a single "
        "SARIF 2.1.0 log for GitHub Code Scanning; text: human-readable "
        "report (discover audits and tool scans)",
    )
    ap.add_argument(
        "--quiet",
        action="store_true",
        help="只输出摘要与退出码，不逐工具打印（给 CI 门禁用；配合 --cache 时"
        "重复扫描只需读一个极小的缓存条目）",
    )
    ap.add_argument(
        "--cache",
        action="store_true",
        help="复用未变化输入的扫描结果（内容哈希 + 规则集指纹；仅默认 jsonl 路径，"
        "不缓存 --pin/--capability/--cross-tool 等有副作用的模式）",
    )
    ap.add_argument(
        "--cross-tool",
        action="store_true",
        help="同时检查工具之间的结构矛盾（共享前置、前置成环、引用不存在的工具）",
    )
    ap.add_argument(
        "--fail-on-cross-tool", action="store_true", help="跨工具检查出现 high 发现时退出码 1"
    )
    ap.add_argument(
        "--annotation-report",
        default=None,
        type=pathlib.Path,
        metavar="PATH",
        help="把注解门结果（violations/warnings/tier_mismatches）写成 JSON 工件；只出报告不改变退出码",
    )
    ap.add_argument(
        "--schema-log",
        default=None,
        type=pathlib.Path,
        metavar="PATH",
        help="把每次扫描的 schema hash（含上一次值）追加到 JSONL 变更日志",
    )
    ap.add_argument(
        "--schema-log-ts",
        default=None,
        help="写 schema 日志时使用的时间戳（ISO8601 UTC；默认当前时间）",
    )
    args = ap.parse_args(argv)

    if args.discover:
        return _run_discover(args)
    if not args.tools:
        ap.error("either a tools JSON path or --discover is required")

    want_capability = (
        args.capability
        or args.fail_on_capability
        or args.require_annotations
        or args.annotation_report
    )

    # 内容哈希缓存：命中就原样回放上次的输出与退出码，未命中再执行扫描。
    cache_key: str | None = None
    if (
        args.cache
        and args.format == "jsonl"
        and not args.pin
        and not want_capability
        and not args.cross_tool
        and not args.fail_on_cross_tool
        and not args.annotation_report
        and not args.schema_log
    ):
        try:
            raw = pathlib.Path(args.tools).read_bytes()
        except OSError:
            raw = None
        if raw is not None:
            cache_key = scan_cache.key_for(
                raw, fail_on_hit=args.fail_on_hit, quiet=args.quiet
            )
            hit = scan_cache.load(cache_key)
            if hit is not None:
                sys.stdout.write(hit["stdout"])
                sys.stderr.write(hit["summary"] + "\n")
                return hit["exit"]

    from .scan import check_drift, digest_tool, scan_server, scan_tool
    from .drift import schema_hash
    from .schema_log import append_schema_log, schema_log_entry

    if want_capability:
        from .capability import (
            annotation_violations,
            scan_capability,
            summarise,
            tier_mismatches,
        )
    else:
        annotation_violations = scan_capability = summarise = tier_mismatches = None

    tools = load_tools(args.tools)
    want_capability = (
        args.capability
        or args.fail_on_capability
        or args.require_annotations
        or args.annotation_report
    )
    capability_results: list[dict] = []

    pinned: dict[str, object] = {}
    snapshots: dict[str, dict] = {}
    pin_path = pathlib.Path(args.pin) if args.pin else None
    if pin_path and pin_path.exists():
        data = json.loads(pin_path.read_text(encoding="utf-8"))
        pinned = data.get("digests", {})
        snapshots = data.get("tools", {})

    # --format sarif must emit exactly ONE json document on stdout, so anything that
    # is not the SARIF log is diverted to stderr in that mode. Text mode keeps
    # stdout human-readable the same way: per-tool JSON lines are suppressed and
    # auxiliary machine emits are diverted to stderr.
    as_sarif = args.format == "sarif"
    as_text = args.format == "text"

    def emit(obj) -> None:
        print(
            json.dumps(obj, ensure_ascii=False),
            file=sys.stderr if (as_sarif or as_text) else sys.stdout,
        )

    schema_log_rows = 0
    log_ts = args.schema_log_ts or datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
    flagged = 0
    scan_results: list[dict] = []
    captured: list[str] = []
    server_results = scan_server(tools) if args.server_context else None
    for index, t in enumerate(tools):
        result = server_results[index] if server_results is not None else scan_tool(t)
        scan_results.append(result)
        if result["flagged"]:
            flagged += 1
        if cache_key is not None:
            if not args.quiet:
                captured.append(json.dumps(result, ensure_ascii=False))
        elif not as_text and not args.quiet:
            emit(result)
        if want_capability:
            capability = scan_capability(t)
            capability_results.append(capability)
            emit({"capability": capability})
        if pinned or pin_path or args.schema_log:
            if pinned:
                emit(check_drift(t, pinned, snapshots))
            name = t.get("name", "?")
            prev_value = pinned.get(name)
            prev_digest = (
                prev_value
                if isinstance(prev_value, str)
                else (prev_value or {}).get("digest")
                if isinstance(prev_value, dict)
                else None
            )
            prev_schema = prev_value.get("schema_hash") if isinstance(prev_value, dict) else None
            if prev_schema is None and name in snapshots:
                prev_schema = schema_hash(snapshots[name])
            if args.schema_log:
                entry = schema_log_entry(
                    t,
                    prev_schema_hash=prev_schema,
                    prev_digest=prev_digest,
                    source=str(args.tools),
                    ts=log_ts,
                )
                append_schema_log(args.schema_log, entry)
                schema_log_rows += 1
            # Only --pin / --schema-log need hashes+snapshots (HEAD perf guard).
            if pin_path or args.schema_log:
                pinned[name] = {"digest": digest_tool(t), "schema_hash": schema_hash(t)}
                snapshots[name] = t

    if pin_path:
        pin_path.write_text(
            json.dumps({"digests": pinned, "tools": snapshots}, ensure_ascii=False, indent=1),
            encoding="utf-8",
        )

    summary = {"scanned": len(tools), "flagged": flagged}
    if args.schema_log:
        summary["schema_log_rows"] = schema_log_rows
    violations: list[dict] = []
    warnings: list[dict] = []
    mismatches: list[dict] = []
    if want_capability:
        summary["capability"] = summarise(capability_results)
    if args.require_annotations or args.annotation_report:
        violations, warnings = annotation_violations(tools, capability_results)
        mismatches = tier_mismatches(tools, capability_results)
    if args.require_annotations:
        summary["annotation_violations"] = len(violations)
        summary["annotation_warnings"] = len(warnings)
        emit({"annotations": {"violations": violations, "warnings": warnings}})
    if args.annotation_report:
        try:
            args.annotation_report.write_text(
                json.dumps(
                    {"violations": violations, "warnings": warnings, "tier_mismatches": mismatches},
                    ensure_ascii=False,
                    indent=2,
                )
                + "\n",
                encoding="utf-8",
            )
        except OSError as exc:
            print(
                json.dumps(
                    {"status": "NOT_ASSESSED", "error": f"annotation-report unwritable: {exc}"}
                ),
                file=sys.stderr,
            )
            return 2
    cross_report = None
    if args.cross_tool or args.fail_on_cross_tool:
        from .cross_tool import analyze as analyze_cross_tool

        cross_report = analyze_cross_tool(tools)
        if cross_report["n_findings"]:
            emit({"cross_tool": cross_report["findings"]})
        print(
            json.dumps(
                {k: cross_report[k] for k in ("n_tools", "n_findings", "checks")},
                ensure_ascii=False,
            ),
            file=sys.stderr,
        )

    if as_sarif:
        from .sarif import to_sarif

        print(
            json.dumps(
                to_sarif(scan_results, artifact_uri=args.tools, version=_version()),
                ensure_ascii=False,
                indent=2,
            )
        )
    destructive = summary.get("capability", {}).get("destructive", [])
    fail = (
        (args.fail_on_hit and flagged)
        or (args.fail_on_capability and destructive)
        or (args.require_annotations and violations)
        or (
            args.fail_on_cross_tool
            and cross_report
            and any(f["severity"] == "high" for f in cross_report["findings"])
        )
    )
    exit_code = 1 if fail else 0
    summary_line = json.dumps(summary, ensure_ascii=False)
    if cache_key is not None:
        blob = "\n".join(captured) + ("\n" if captured else "")
        scan_cache.store(
            cache_key, stdout=blob, summary=summary_line, exit_code=exit_code
        )
        sys.stdout.write(blob)
    print(summary_line, file=sys.stderr)

    if as_text:
        print(f"扫描 {len(scan_results)} 个工具，{flagged} 个命中投毒规则。")
        for r in scan_results:
            if not r["flagged"]:
                continue
            print(f"- {r['name']}：{len(r['hits'])} 条命中")
            for h in r["hits"]:
                why = h.get("detail") or h.get("why", "")
                match = h.get("match", "")
                suffix = f"（匹配：{match}）" if match else ""
                print(f"    [{h.get('severity', '?')}] {h.get('rule', '?')} — {why}{suffix}")
        if not flagged:
            print("未发现命中。")

    return exit_code


if __name__ == "__main__":
    raise SystemExit(main())
