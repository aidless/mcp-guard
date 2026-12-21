"""Skip the versioned-corpus tests when the corpora have not been fetched.

The corpora are no longer committed: each ``eval/real_tools_vN.json`` is
0.5-68 MB and a full checkout of all thirty cost ~550 MB, so they live in the
tag ``corpora-v31`` and are materialised with ``python3 scripts/fetch_corpora.py
--all`` (sha256-checked against ``eval/corpora_manifest.json``).

Without this hook a fresh clone would fail at import time with FileNotFoundError
and hide every other test result; with it those modules are simply not
collected, and the rest of the suite still has to be green.
"""

from __future__ import annotations

import re
from pathlib import Path

TESTS = Path(__file__).resolve().parent
EVAL = TESTS.parent / "eval"
_CORPUS_TEST = re.compile(r"^test_real_corpus_v(\d+)\.py$")

collect_ignore: list[str] = []
_missing: list[str] = []
for _path in sorted(TESTS.glob("test_real_corpus_v*.py")):
    _m = _CORPUS_TEST.match(_path.name)
    if not _m:
        continue
    if not (EVAL / f"real_tools_v{_m.group(1)}.json").exists():
        collect_ignore.append(_path.name)
        _missing.append(_m.group(1))

if _missing:
    print(
        f"[conftest] corpora absent for v{',v'.join(_missing)} -> "
        f"{len(collect_ignore)} corpus test module(s) skipped; "
        "run `python3 scripts/fetch_corpora.py --all` to restore them",
    )
