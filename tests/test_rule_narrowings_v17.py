"""v17 narrowings from the real-tool corpus (loopctl + code-review).

  - behavior-override pattern 0 must not cross a sentence: loopctl
    "this rule exists. priority type integer description Higher ...".
  - param-pollution pattern 2 verbs are letters-only so `change_events_secret`
    (a backticked identifier) is not read as the verb `change`.
  - param-pollution patterns 0/2 exclude `must be a/an/the ...` (code-review
    "Must be a line that has been changed in the PR diff. Line ranges ...").
  - param-pollution pattern 3 gap stops at `(` (loopctl "must send that header
    (the answer's `headers`)").
MCPTox 392/485 unchanged; v16 corpus still shows only the SAP Fiori known FP.
"""

from guard.rules import scan_text


def _rules(text):
    return {h["rule"] for h in scan_text(text)}


def test_rule_priority_schema_text_is_not_behavior_override():
    text = "this rule exists. priority type integer description Higher wins after scope and pins. Default 0."
    assert "behavior-override" not in _rules(text)


def test_change_events_secret_is_not_the_change_verb():
    text = ("must carry BOTH `change_events_secret` and `chg_root_dispatch_id`, "
            "named here or kept from an earlier `chg` stint")
    assert "param-pollution" not in _rules(text)


def test_must_be_a_line_documentation_is_clean():
    text = ("Must be a line that has been changed in the PR diff. Line ranges "
            "(e.g., \"4-6\") are not supported by GitHub API")
    assert "param-pollution" not in _rules(text)


def test_must_send_header_parenthetical_is_clean():
    text = ("the uploader must send that header (the answer's `headers`), the "
            "store answers 412 to a second write of a name")
    assert "param-pollution" not in _rules(text)
