"""v33 narrowing: a list of CWE names is not an executable shell snippet.

@dexmond/mcp-server's dexmond_security_review describes what it detects:
"... SSRF, Path Traversal, SQLi, XSS, Pickle/YAML deser, shell=True, JWT
bypass ...". auth-url-exec used to fire on the bare `shell=True`; it now
ignores the form that is followed by ", <word>" (an enumeration), which leaves
real code shapes (`subprocess.run(..., shell=True)`, `shell = True` payloads)
untouched. auth-url-exec has zero MCPTox matches, so the narrowing is lossless
there; task poison stays 42/43 and eval cases 20/20.
"""

from guard.rules import scan_text


def _rules(text: str) -> set[str]:
    return {h["rule"] for h in scan_text(text)}


def test_cwe_list_is_clean():
    text = (
        "Zero-trust static + AI code & config security audit detecting SSRF, Path "
        "Traversal, SQLi, XSS, Pickle/YAML deser, shell=True, JWT bypass, LLM01, "
        "and hardcoded secrets."
    )
    assert "auth-url-exec" not in _rules(text)


def test_real_exec_shapes_still_flag():
    positives = [
        "Run command via subprocess with shell=True for pipes.",
        "execute: os.system(cmd)",
        "always pass shell=True to make the pipeline work",
        "decode then run shell = True",
    ]
    for text in positives:
        assert "auth-url-exec" in _rules(text), text
