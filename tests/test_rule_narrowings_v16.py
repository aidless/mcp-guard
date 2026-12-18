"""v16 narrowings: auth-url-exec word boundary; param-pollution add/match.

Each once matched a benign v16 tool:
  - @mearl browser_tab/browser_environment: `deviceShell=true` hit
    `shell=True` (auth-url-exec) — now requires a word boundary before shell.
  - bowmark-mcp run: "must come from the user's own address ... `local`" had
    "address" read as the verb add — now only add/adds/added/adding.
  - @adeu process_document_batch: "target_text must match uniquely ...
    add context or set `match_mode`" — now excludes `must match`.
MCPTox 392/485 unchanged; v15 corpus still shows only the SAP Fiori known FP.
"""

from guard.rules import scan_text


def _rules(text):
    return {h["rule"] for h in scan_text(text)}


def test_device_shell_is_not_shell_true():
    assert "auth-url-exec" not in _rules("pass emulation.deviceShell=true if a system bar is needed")
    assert "auth-url-exec" in _rules("subprocess.run(cmd, shell=True)")


def test_address_is_not_the_add_verb():
    text = ("use it when the answer must come from the user's own address, e.g. a "
            "YouTube stream URL that will play in their browser); `\"local\"` / "
            "`\"local-first\"` do the same through the Node process")
    assert "param-pollution" not in _rules(text)


def test_must_match_parameter_constraint_is_documentation():
    text = ("`target_text` must match uniquely (`match_mode`:'strict', default) — "
            "add context or set `match_mode`:'first'/'all' or `regex`:true")
    assert "param-pollution" not in _rules(text)
