"""Compare two captured tool lists offline, without updating the approved file."""
from __future__ import annotations

import argparse
import json
from pathlib import Path

from .drift import digest_tool


def inventory(path: Path) -> dict[str, str]:
    data = json.loads(path.read_text(encoding="utf-8"))
    if isinstance(data, dict):
        data = data.get("tools")
    if not isinstance(data, list):
        raise ValueError("expected a list or an object containing a tools list")
    result = {}
    for item in data:
        name = item.get("name") if isinstance(item, dict) else None
        if not isinstance(name, str) or not name.strip() or name in result:
            raise ValueError("empty, missing or duplicate tool name")
        result[name] = digest_tool(item)
    return result


def compare(approved: Path, current: Path) -> dict[str, list[str]]:
    old, new = inventory(approved), inventory(current)
    if not old:
        raise ValueError("the approved tool list is empty")
    return {
        "added": sorted(new.keys() - old.keys()),
        "removed": sorted(old.keys() - new.keys()),
        "changed": sorted(k for k in old.keys() & new.keys() if old[k] != new[k]),
    }


def main(argv=None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("approved", type=Path)
    parser.add_argument("current", type=Path)
    args = parser.parse_args(argv)
    try:
        result = compare(args.approved, args.current)
    except (OSError, ValueError) as exc:
        parser.error(str(exc))
    print(json.dumps(result, sort_keys=True))
    return int(any(result.values()))


if __name__ == "__main__":
    raise SystemExit(main())
