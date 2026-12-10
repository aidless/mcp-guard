"""0.5.0 discovery coverage: OpenCode / Zed / Cline schemas, JSONC tolerance,
disabled entries, and remediation (fix) hints on static findings.
"""

from __future__ import annotations

import json
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from guard.cli import _discover_text  # noqa: E402
from guard.discover import (  # noqa: E402
    audit_server,
    discover,
    find_configs,
    live_audit_server,
    load_servers,
)


def _write(path: Path, text: str) -> Path:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(text, encoding="utf-8")
    return path


def test_opencode_local_and_disabled_remote(tmp_path):
    cfg = _write(
        tmp_path / ".config" / "opencode" / "opencode.json",
        json.dumps(
            {
                "mcp": {
                    "demo": {
                        "type": "local",
                        "command": ["python3", "-m", "demo_server"],
                        "environment": {"API_KEY": "test-value"},
                    },
                    "off": {
                        "type": "remote",
                        "url": "https://example.com/mcp",
                        "enabled": False,
                    },
                }
            }
        ),
    )
    servers = load_servers(cfg)
    assert servers["demo"]["command"] == "python3"
    assert servers["demo"]["args"] == ["-m", "demo_server"]
    assert servers["off"]["disabled"] is True

    findings = audit_server("demo", servers["demo"])
    by_rule = {f["rule"]: f for f in findings}
    assert "secret-in-env" in by_rule
    assert "轮换" in by_rule["secret-in-env"]["fix"]
    assert "test-value" not in json.dumps(findings)

    assert audit_server("off", servers["off"]) == []
    live = live_audit_server("off", servers["off"])["live"]
    assert live["status"] == "skipped"
    assert "disabled" in live["reason"]


def test_zed_jsonc_context_servers(tmp_path):
    cfg = _write(
        tmp_path / ".config" / "zed" / "settings.json",
        """{
          // my MCP servers
          "context_servers": {
            "demo": {
              "source": "custom",
              "command": "echo",
              "args": ["hi"],
              "env": {"TOKEN": "abc",}, /* trailing commas are JSONC-tolerated */
            },
          },
        }""",
    )
    servers = load_servers(cfg)
    assert servers["demo"]["command"] == "echo"
    rules = {f["rule"] for f in audit_server("demo", servers["demo"])}
    assert "secret-in-env" in rules


def test_cline_config_is_found(tmp_path):
    _write(
        tmp_path
        / ".config/Code/User/globalStorage/saoudrizwan.claude-dev/settings/cline_mcp_settings.json",
        json.dumps({"mcpServers": {"demo": {"command": "echo"}}}),
    )
    clients = {c["client"] for c in find_configs(home=tmp_path)}
    assert "cline" in clients


def test_discover_text_renders_fix_hint(tmp_path):
    _write(
        tmp_path / ".config" / "opencode" / "opencode.json",
        json.dumps(
            {
                "mcp": {
                    "demo": {"type": "local", "command": ["echo"], "environment": {"API_KEY": "v"}}
                }
            }
        ),
    )
    report = discover(home=tmp_path)
    out = _discover_text(report, blocked=1, live_flagged=0, live=False)
    assert "修复建议" in out
    assert "轮换" in out
    assert "secret-in-env" in out
