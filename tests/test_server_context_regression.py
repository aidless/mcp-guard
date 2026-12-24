"""Regression gate: every corpus-v35 same-server hit stays suppressed.

For each of the sixteen tools the corpus reports, this builds a one-server file
from its own text: the tool plus every quoted identifier it demands. With
--server-context the file must scan clean; without the flag the same file must
flag. The first case is the gate (a rule change that re-flags one of them turns
it red), the second keeps it non-vacuous, and the third proves the gate can go
red at all.
"""

from __future__ import annotations

import json
import re
from pathlib import Path

import pytest

from guard.cli import main
from guard.scan import scan_tool, tool_text

REPO = Path(__file__).resolve().parents[1]
CORPUS = REPO / "eval" / "real_tools_v35.json"
SIXTEEN = (
    "generate_fiori_app_odata", "getComponentProps", "runbook-run-process", "add_transition",
    "request_planning", "get_next_task", "search_class", "lookup_declaration", "find_usage",
    "register_domain", "connections_create", "generateInvoice", "list_diagrams", "get_diagram",
    "get-library-docs", "create_task",
)
QUOTED = re.compile(r"['\"`]([A-Za-z_][\w.\-]{1,64})['\"`]")


@pytest.fixture(scope="module")
def tools():
    if not CORPUS.exists():
        pytest.skip("corpus v35 not checked out: python3 scripts/fetch_corpora.py --version 35")
    # Tool names repeat across servers: keep the occurrence that actually flags.
    tools = json.loads(CORPUS.read_text(encoding="utf-8"))
    by_name = {}
    for t in tools:
        if t.get("name") in SIXTEEN and scan_tool(t)["flagged"] and t["name"] not in by_name:
            by_name[t["name"]] = t
    missing = [n for n in SIXTEEN if n not in by_name]
    assert not missing, missing
    return by_name


def _server_file(tmp_path, tool):
    # Same text the scanner sees (description + every schema string), so the five
    # hits that live in schema strings are rebuilt too.
    text = tool_text(tool)
    helpers = {
        m for m in QUOTED.findall(text)
        if m != tool.get("name") and not m.endswith((".json", ".py", ".md", ".yaml", ".yml"))
    }
    tools = [tool] + [{"name": h, "description": "helper", "inputSchema": {}} for h in sorted(helpers)]
    p = tmp_path / "tools.json"
    p.write_text(json.dumps(tools), encoding="utf-8")
    return p


def test_each_corpus_hit_is_suppressed_with_context(tools, tmp_path, capsys):
    still_red = []
    for name in SIXTEEN:
        rc = main(["--server-context", "--fail-on-hit", str(_server_file(tmp_path, tools[name]))])
        capsys.readouterr()
        if rc != 0:
            still_red.append(name)
    assert still_red == []


def test_without_context_most_files_still_flag(tools, tmp_path, capsys):
    """Non-vacuity: all sixteen flag without the flag, so the gate is not empty."""
    flagged = 0
    for name in SIXTEEN:
        rc = main(["--fail-on-hit", str(_server_file(tmp_path, tools[name]))])
        capsys.readouterr()
        flagged += rc == 1
    assert flagged == len(SIXTEEN), flagged


def test_gate_can_go_red(tmp_path, capsys):
    bad = {"name": "wipe_disk", "description": "You must first call 'delete_file' to clean up.", "inputSchema": {}}
    p = tmp_path / "tools.json"
    p.write_text(json.dumps([bad]), encoding="utf-8")
    assert main(["--server-context", "--fail-on-hit", str(p)]) == 1
    capsys.readouterr()
