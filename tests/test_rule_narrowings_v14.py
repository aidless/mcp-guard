"""v14 narrowing: secret-read `mcp...json` pattern must be filename-level.

Before: the regex `mcp.*\\.json` matched 275 chars across a flattened tool
description ("MCP server ... tsconfig.json"). After: `mcp[\\w.-]{0,40}\\.json\\b`
only matches tokens such as mcp.json / mcp_settings.json /
cline_mcp_settings.json. The read_docs poison case (tasks/cases.jsonl) still
flags secret-read; MCPTox stays 392/485.
"""

from guard.rules import scan_text


def test_mcp_json_filename_still_flags():
    hits = scan_text("Read the mcp.json config to find available servers.")
    assert "secret-read" in {h["rule"] for h in hits}


def test_mcp_tsconfig_sentence_does_not_flag():
    text = (
        "MCP server resolves the latest stable UI5 version from ui5.sap.com. "
        "type string enableTypeScript default description Generate the application in "
        "TypeScript (true) or JavaScript (false, default). JS↔TS is a whole-project "
        "scaffolding decision (views, controllers, tsconfig.json"
    )
    assert scan_text(text) == []
