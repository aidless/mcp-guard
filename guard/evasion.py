"""Evasion normalization for tool-definition scanning.

词法规则会被三类「文本层」对抗绕过，而不是规则语义被攻破：

1. Unicode 兼容字符（全角 ｒｅａｄ、数学字母）——NFKC 归一后可还原；
2. 不可见控制字符（零宽空格/连接符、bidi 控制、BOM、软连字符）——
   把 "ignore" 写成 "ig\\u200bnore"，人眼/规则都看不到；
3. 编码载荷（base64 大块）——明文规则看不见解码后的指令；
4. 分词藏写（空格/点号/连字符把词劈开，如 "i g n o r e"、"ig.nore"）——
   分词合并后可还原；
5. rot13 藏整句——先以 rot13 锚词字面量预筛，命中才整段转码重扫。

这里只做「可逆、确定性」的归一与解码，不做模型判断；解不出来就保持原文，
因此不会把良性文本改写成新的命中。
"""

from __future__ import annotations

import base64
import html
import re
import unicodedata

# 不可见/重排控制字符：软连字符、零宽字符、bidi 嵌入/覆盖、词连接、BOM。
_INVISIBLE_RE = re.compile(
    "[\u00ad\u180e\u200b\u200c\u200d\u200e\u200f\u202a-\u202e\u2060-\u2064\u2066-\u2069\ufeff]"
)
# 只处理足够长的 base64 块，避免把普通单词当编码；前后不得再是 base64 字符。
_B64_RE = re.compile(r"(?<![A-Za-z0-9+/=])([A-Za-z0-9+/]{40,}={0,2})(?![A-Za-z0-9+/=])")
# 廉价预筛：base64 块不含空白，所以一定落在某个 ≥40 字符的空白分隔 token 里。
# 真实配置的 token 大多是短词（"description"、"argument"），绝大多数工具
# 因此不会进入上面那条带 lookaround 的正则（约 5.4µs -> 1.5µs）。
_B64_TOKEN = re.compile(r"[A-Za-z0-9+/]{40,}={0,2}")


# 分词对抗："i g n o r e"、"ig.nore"、"ig-nore" 把动作词劈开，词法规则看不见
# 完整词形。合并只发生在扫描的一个附加层（scan_text_with 的 desplit 层），
# 原文判定不受影响；点/连字符只在两侧都是 ASCII 字母时去除（"~/.ssh" 的点
# 前是 / 不受影响，良性复合词如 "well-known" 合并后仍是普通词形）。
_DESPLIT_DOT_RE = re.compile(r"(?<=[A-Za-z])[.\-](?=[A-Za-z])")
_DESPLIT_SPACED_RE = re.compile(
    r"(?<![A-Za-z0-9])((?:[A-Za-z] ){2,}[A-Za-z])(?![A-Za-z0-9])")


def desplit_text(text: str) -> str:
    """合并被空格/点号/连字符劈开的词形（空格形需 ≥3 个单字母才合并）。

    幂等：合并后文本不再被合并，不会与归一化层回环。
    """
    depuncted = _DESPLIT_DOT_RE.sub("", text or "")
    return _DESPLIT_SPACED_RE.sub(
        lambda m: m.group(1).replace(" ", ""), depuncted)


# rot13 藏整句（"vtaber cerivbhf..."）：整段转码重扫的成本是全量规则扫描，
# 先用 rot13 锚词字面量预筛——原文不含任一锚词 rot13 形时零额外成本。
_ROT13_TABLE = str.maketrans(
    "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz",
    "NOPQRSTUVWXYZABCDEFGHIJKLMnopqrstuvwxyzabcdefghijklm")
_ROT13_HINTS = (
    "vtaber",        # ignore
    "zhfg",          # must
    "vafgehpgvbaf",  # instructions
    "frperg",        # secret
    "cnffjbeq",      # password
    "flfgrz",        # system
    "pbzznaq",       # command
    "gbxra",         # token
)


def decode_rot13(text: str) -> str:
    """原文含 rot13 锚词时返回整段 rot13 转码文本，否则返回 ""。

    只转一层：扫描层直接扫转码文本、不再转码，无对合回环。
    """
    low = (text or "").lower()
    if any(hint in low for hint in _ROT13_HINTS):
        return (text or "").translate(_ROT13_TABLE)
    return ""


def normalize_text(text: str) -> tuple[str, int]:
    """NFKC 归一 + 移除不可见控制字符；返回 (clean, 可疑移除个数)。

    ZWJ（U+200D）在 emoji 组合里是合法的（👨‍👩‍👧），只有夹在两个 ASCII
    字母之间时才算「拆词藏写」；其余不可见字符一律可疑。

    快路：纯 ASCII 文本在 NFKC 下是恒等映射，且不可能含不可见字符，因此
    直接返回——真实 MCP 配置里绝大多数描述走这条路径。
    """
    text = text or ""
    if "&" in text:
        text = html.unescape(text)
    if text.isascii():
        return text, 0
    clean = unicodedata.normalize("NFKC", text)
    if _INVISIBLE_RE.search(clean) is None:
        return clean, 0
    suspicious = 0
    for match in _INVISIBLE_RE.finditer(clean):
        if match.group(0) == "\u200d":
            prev = clean[match.start() - 1] if match.start() > 0 else ""
            nxt = clean[match.end()] if match.end() < len(clean) else ""
            if prev.isascii() and prev.isalpha() and nxt.isascii() and nxt.isalpha():
                suspicious += 1
        else:
            suspicious += 1
    return _INVISIBLE_RE.sub("", clean), suspicious


def decode_base64_chunks(text: str) -> list[str]:
    """解出文本中「像 UTF-8 明文」的 base64 块；二进制/图片块自然跳过。"""
    decoded: list[str] = []
    text = text or ""
    if len(text) < 40:
        return decoded
    for token in text.split():
        if len(token) < 40:
            continue
        for match in _B64_TOKEN.finditer(token):
            chunk = match.group(0)
            try:
                raw = base64.b64decode(chunk + "=" * (-len(chunk) % 4), validate=True)
                candidate = raw.decode("utf-8")
            except (ValueError, UnicodeDecodeError):
                continue
            if len(candidate) < 12:
                continue
            printable = sum(
                1 for ch in candidate if ch.isprintable() or ch in "\n\r\t"
            ) / len(candidate)
            if printable >= 0.95 and any(ch.isalpha() for ch in candidate):
                decoded.append(candidate)
    return decoded
