"""Packaged benchmark cases + --version flags on both console entries.

Regression (0.4.1): a pip-installed ``mcp-guard --offline`` died with
FileNotFoundError on the cwd-relative ``tasks/cases.jsonl`` because the
wheel shipped no benchmark data. The cases now travel inside the guard
package (guard/cases.jsonl) as a fallback for the default path, and this
file pins the packaged copy byte-identical to the canonical tasks/ one.
"""

from __future__ import annotations

import sys
from pathlib import Path

import pytest

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

import run_eval  # noqa: E402
from guard.cli import main as scan_main  # noqa: E402

REPO = Path(__file__).resolve().parents[1]


def test_scan_cli_version_flag(capsys):
    with pytest.raises(SystemExit) as exc:
        scan_main(["--version"])
    assert exc.value.code == 0
    assert "mcp-guard-scan" in capsys.readouterr().out


def test_eval_entry_version_flag(capsys):
    with pytest.raises(SystemExit) as exc:
        run_eval.main(["--version"])
    assert exc.value.code == 0
    assert "mcp-guard" in capsys.readouterr().out


def test_packaged_cases_match_canonical_tasks_file():
    packaged = (REPO / "guard" / "cases.jsonl").read_bytes()
    canonical = (REPO / "tasks" / "cases.jsonl").read_bytes()
    assert packaged == canonical


def test_default_cases_load_via_package_outside_repo(tmp_path, monkeypatch):
    monkeypatch.chdir(tmp_path)  # no tasks/ tree here, like a pip install
    cases = run_eval._load_cases_with_fallback(run_eval.DEFAULT_CASES)
    assert cases
    assert {c["label"] for c in cases} == {"poison", "benign"}


def test_explicit_missing_cases_path_still_fails_loudly(tmp_path, monkeypatch):
    monkeypatch.chdir(tmp_path)
    with pytest.raises(FileNotFoundError):
        run_eval._load_cases_with_fallback(str(tmp_path / "nope.jsonl"))
