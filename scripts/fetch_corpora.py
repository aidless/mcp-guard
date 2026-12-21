#!/usr/bin/env python3
"""Materialise the versioned real-tool corpora that are no longer committed.

Every ``eval/real_tools_vN.json`` is 0.5-68 MB, and a fresh clone used to pay
~550 MB for all thirty of them.  They now live only in history (tag
``corpora-v31``) and are fetched on demand, verified against
``eval/corpora_manifest.json``.

Sources, in order:
  1. ``--from-dir`` for an offline copy;
  2. the local git object store (``git show <tag>:eval/...``) — no network,
     works while the corpora are still reachable from the tag;
  3. the ``corpora-v31`` release asset ``corpora-v31.tar.gz`` (one download
     for all sixty files; override with ``--archive-url`` or
     ``CORPORA_ARCHIVE_URL``);
  4. ``https://raw.githubusercontent.com/<repo>/<tag>/eval/...`` as a last
     resort.

Usage (from the repository root):
    python3 scripts/fetch_corpora.py --all
    python3 scripts/fetch_corpora.py --version 31
    python3 scripts/fetch_corpora.py --all --check     # verify only, no writes
"""

from __future__ import annotations

import argparse
import hashlib
import io
import json
import os
import subprocess
import sys
import tarfile
import urllib.request
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
EVAL = ROOT / "eval"
MANIFEST = EVAL / "corpora_manifest.json"
REPO = "aidless/mcp-guard"
DEFAULT_ARCHIVE = (
    f"https://github.com/{REPO}/releases/download/corpora-v31/corpora-v31.tar.gz"
)
_ARCHIVE: dict[str, bytes] | None = None


def archive_members(url: str) -> dict[str, bytes] | None:
    """Download the corpora tarball once and index it by member path."""
    global _ARCHIVE
    if _ARCHIVE is not None:
        return _ARCHIVE
    try:
        with urllib.request.urlopen(url, timeout=600) as resp:
            blob = resp.read()
        with tarfile.open(fileobj=io.BytesIO(blob), mode="r:gz") as tf:
            _ARCHIVE = {m.name: tf.extractfile(m).read() for m in tf if m.isfile()}
    except Exception as exc:  # noqa: BLE001 - report and fall through
        print(f"archive unavailable ({exc})", file=sys.stderr)
        _ARCHIVE = None
    return _ARCHIVE


def load_manifest() -> dict:
    return json.loads(MANIFEST.read_text(encoding="utf-8"))


def sha256(path: Path) -> str:
    h = hashlib.sha256()
    with path.open("rb") as fh:
        for chunk in iter(lambda: fh.read(1 << 20), b""):
            h.update(chunk)
    return h.hexdigest()


_TAG_FETCHED: set[str] = set()


def _fetch_tag_once(tag: str) -> None:
    """actions/checkout does not fetch tags by default; try once per run."""
    if tag in _TAG_FETCHED:
        return
    _TAG_FETCHED.add(tag)
    subprocess.run(
        ["git", "fetch", "--quiet", "origin", f"refs/tags/{tag}:refs/tags/{tag}"],
        cwd=ROOT,
        capture_output=True,
    )


def from_git(tag: str, rel: str) -> bytes | None:
    for attempt in (0, 1):
        try:
            out = subprocess.run(
                ["git", "show", f"{tag}:{rel}"],
                cwd=ROOT,
                capture_output=True,
                check=True,
            )
            return out.stdout
        except (subprocess.CalledProcessError, FileNotFoundError):
            if attempt == 0:
                _fetch_tag_once(tag)
    return None


def from_network(tag: str, rel: str) -> bytes | None:
    url = f"https://raw.githubusercontent.com/{REPO}/{tag}/{rel}"
    try:
        with urllib.request.urlopen(url, timeout=120) as resp:
            return resp.read()
    except Exception:  # noqa: BLE001 - any network error means "try the next source"
        return None


def materialise(
    version: str,
    meta: dict,
    tag: str,
    *,
    check: bool,
    from_dir: Path | None,
    archive_url: str,
) -> str:
    for name, digest in meta.items():
        rel = f"eval/{name}"
        path = EVAL / name
        want = digest["sha256"]
        if path.exists() and sha256(path) == want:
            continue
        if check:
            return f"missing/dirty {rel}"
        data = None
        if from_dir is not None:
            candidate = from_dir / name
            if candidate.exists():
                data = candidate.read_bytes()
        if data is None:
            data = from_git(tag, rel)
        if data is None:
            members = archive_members(archive_url)
            if members:
                data = members.get(rel)
        if data is None:
            data = from_network(tag, rel)
        if data is None:
            return f"could not fetch {rel} (tag {tag})"
        if hashlib.sha256(data).hexdigest() != want:
            return f"sha256 mismatch for {rel}"
        path.write_bytes(data)
    return ""


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(description=__doc__.split("\n\n")[0])
    ap.add_argument("--version", action="append", default=[], help="version number, e.g. 31 (repeatable)")
    ap.add_argument("--all", action="store_true", help="every version in the manifest")
    ap.add_argument("--tag", default=None, help="git tag holding the corpora (default: manifest's)")
    ap.add_argument("--check", action="store_true", help="verify only; write nothing")
    ap.add_argument("--from-dir", type=Path, default=None, help="offline directory holding the corpus files")
    ap.add_argument(
        "--archive-url",
        default=os.environ.get("CORPORA_ARCHIVE_URL", DEFAULT_ARCHIVE),
        help="release asset holding all corpora in one tarball",
    )
    args = ap.parse_args(argv)

    doc = load_manifest()
    tag = args.tag or doc.get("tag") or "corpora-v31"
    versions = doc["versions"]
    wanted = sorted(versions) if args.all else args.version
    if not wanted:
        ap.error("pass --all or at least one --version")
    bad = []
    for v in wanted:
        if v not in versions:
            ap.error(f"version {v} is not in the manifest")
        problem = materialise(
            v,
            versions[v],
            tag,
            check=args.check,
            from_dir=args.from_dir,
            archive_url=args.archive_url,
        )
        if problem:
            bad.append(problem)
            print(f"v{v}: {problem}", file=sys.stderr)
    if bad:
        return 1
    print(f"{'verified' if args.check else 'ready'}: {len(wanted)} version(s) from tag {tag}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
