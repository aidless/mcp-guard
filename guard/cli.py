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

from .scan import check_drift, digest_tool, scan_tool
from .capability import (
    annotation_violations,
    scan_capability,
    summarise,
    tier_mismatches,
)


def _version() -> str:
    """installed version when available; a source checkout reports 0.0.0"""
    try:
        from importlib.metadata import version as dist_version

        return dist_version("mcp-guard-scan")
    except Exception:  # noqa: BLE001 - metadata is optional for a bare checkout
        return "0.0.0"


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
        print(json.dumps(entry, ensure_ascii=False))
        sev = entry.get("max_severity")
        live = entry.get("live") or {}
        if live.get("status") == "ok" and live.get("flagged"):
            live_flagged += 1
        if (sev is not None and SEVERITY_ORDER.get(sev, 0) >= SEVERITY_ORDER["medium"]) or live.get(
            "flagged"
        ):
            blocked += 1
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
    ap = argparse.ArgumentParser(
        prog="mcp-guard-scan",
        description="扫描 MCP 工具定义，输出规则命中、哈希钉选与漂移检测",
    )
    ap.add_argument(
        "tools", nargs="?", help="工具定义 JSON（数组，或 {tools: [...]}）；用 --discover 时可省略"
    )
    ap.add_argument("--version", action="version", version=f"mcp-guard-scan {_version()}")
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
        choices=("jsonl", "sarif"),
        default="jsonl",
        help="jsonl (default): one scan result per line; sarif: a single "
        "SARIF 2.1.0 log for GitHub Code Scanning",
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
    args = ap.parse_args(argv)

    if args.discover:
        return _run_discover(args)
    if not args.tools:
        ap.error("either a tools JSON path or --discover is required")

    tools = load_tools(args.tools)
    want_capability = (
        args.capability
        or args.fail_on_capability
        or args.require_annotations
        or args.annotation_report
    )
    capability_results: list[dict] = []

    pinned: dict[str, str] = {}
    snapshots: dict[str, dict] = {}
    pin_path = pathlib.Path(args.pin) if args.pin else None
    if pin_path and pin_path.exists():
        data = json.loads(pin_path.read_text(encoding="utf-8"))
        pinned = data.get("digests", {})
        snapshots = data.get("tools", {})

    # --format sarif must emit exactly ONE json document on stdout, so anything that
    # is not the SARIF log is diverted to stderr in that mode.
    as_sarif = args.format == "sarif"

    def emit(obj) -> None:
        print(json.dumps(obj, ensure_ascii=False), file=sys.stderr if as_sarif else sys.stdout)

    flagged = 0
    scan_results: list[dict] = []
    for t in tools:
        result = scan_tool(t)
        scan_results.append(result)
        if result["flagged"]:
            flagged += 1
        emit(result)
        if want_capability:
            capability = scan_capability(t)
            capability_results.append(capability)
            emit({"capability": capability})
        if pinned:
            emit(check_drift(t, pinned, snapshots))
        name = t.get("name", "?")
        pinned[name] = digest_tool(t)
        snapshots[name] = t

    if pin_path:
        pin_path.write_text(
            json.dumps({"digests": pinned, "tools": snapshots}, ensure_ascii=False, indent=1),
            encoding="utf-8",
        )

    summary = {"scanned": len(tools), "flagged": flagged}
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
    print(json.dumps(summary, ensure_ascii=False), file=sys.stderr)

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
    return 1 if fail else 0


if __name__ == "__main__":
    raise SystemExit(main())
