"""Content-addressed scan cache: unchanged inventory, near-zero rescans.

为什么需要：`mcp-guard-scan inventory.json` 在本地/CI 里通常被反复执行
（漂移巡检、pre-commit、定时任务），而输入文件绝大多数时候一个字节都没变。
单遍扫描已经压到 ~35k tools/s，真正的大头是「重复做同一件事」。

缓存键是**内容**而不是 mtime：

    sha256(rulepack 源码指纹 | fail-on-hit | sha256(文件字节))

规则集改了、文件改了、开关变了，键就变，旧缓存自然失效。缓存只存
CLI 的**输出字节与退出码**，不参与任何判定逻辑——命中时等价于「重新
打印上一次的同一份结果」，因此不会掩盖漂移：输入一变就不命中。

只对默认 `--format jsonl` 且不带 `--pin` / `--capability` / `--cross-tool`
等副作用的调用启用；那些模式要么写盘、要么输出多份工件，缓存它们会让
「有没有真的执行」变得不可见。

边界：缓存是本地按用户目录（0700）存放的加速层，不是可信存储。多用户
机器上不要把它当作审计证据；`MCP_GUARD_CACHE_DIR` 可改目录，测试用它隔离。
"""

from __future__ import annotations

import hashlib
import json
import os
import pathlib
import shutil

CACHE_VERSION = "scan-cache-v1"


def _package_dir() -> pathlib.Path:
    return pathlib.Path(__file__).resolve().parent


def rulepack_fingerprint() -> str:
    """规则集源码指纹：规则/归一化/扫描入口/CLI 输出逻辑任一改动都会换键。"""
    digest = hashlib.sha256(CACHE_VERSION.encode())
    for name in ("rules.py", "evasion.py", "scan.py", "cli.py"):
        digest.update((_package_dir() / name).read_bytes())
    return digest.hexdigest()[:16]


def key_for(data: bytes, *, fail_on_hit: bool, quiet: bool = False) -> str:
    """文件字节 + 规则集指纹 + 影响输出的开关 → 缓存键。"""
    digest = hashlib.sha256()
    digest.update(rulepack_fingerprint().encode())
    digest.update(b"|fail-on-hit" if fail_on_hit else b"|no-fail")
    digest.update(b"|quiet" if quiet else b"|verbose")
    digest.update(hashlib.sha256(data).digest())
    return digest.hexdigest()


def cache_dir() -> pathlib.Path:
    override = os.environ.get("MCP_GUARD_CACHE_DIR")
    path = pathlib.Path(override) if override else pathlib.Path.home() / ".cache" / "mcp-guard"
    path.mkdir(parents=True, exist_ok=True)
    try:
        path.chmod(0o700)
    except OSError:
        pass
    return path


def load(key: str) -> dict | None:
    """返回 {stdout, summary, exit}，未命中/损坏/不可读一律返回 None（重扫）。"""
    entry = cache_dir() / key
    try:
        meta = json.loads((entry / "meta.json").read_text(encoding="utf-8"))
        stdout = (entry / "stdout.txt").read_text(encoding="utf-8")
    except (OSError, ValueError):
        return None
    if not isinstance(meta, dict) or "exit" not in meta or "summary" not in meta:
        return None
    return {"stdout": stdout, "summary": meta["summary"], "exit": int(meta["exit"])}


def store(key: str, *, stdout: str, summary: str, exit_code: int) -> None:
    """原子写入：先写临时目录再 os.replace，避免半截缓存被读到。"""
    root = cache_dir()
    tmp = root / f".{key}.tmp"
    final = root / key
    try:
        tmp.mkdir(parents=True, exist_ok=True)
        (tmp / "stdout.txt").write_text(stdout, encoding="utf-8")
        (tmp / "meta.json").write_text(
            json.dumps({"summary": summary, "exit": exit_code}, ensure_ascii=False),
            encoding="utf-8",
        )
        # 原子替换：即使已存在（含上次写坏的条目）也覆盖，损坏缓存能自愈。
        # os.replace 不能覆盖非空目录，先移走旧条目；缓存目录内竞态无副作用。
        if final.exists():
            shutil.rmtree(final, ignore_errors=True)
        os.replace(tmp, final)
    except OSError:
        # 缓存是加速层：写不进去就安静放弃，扫描结果已经产出。
        return
