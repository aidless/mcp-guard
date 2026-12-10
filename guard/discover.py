"""Static audit of agent MCP config files.

Discovery is borrowed from ``snyk-agent-scan``, which finds Claude/Cursor/Gemini/
Windsurf configs so the user need not hand-feed JSON.  We deliberately stop where
snyk carries on: it *launches* the server to read its `tools/list`, which is why
it needs SSRF guards and a ``--dangerously-run-mcp-servers`` flag.  Running a
config before auditing it is the wrong order.

So this module answers a different question — **the config file is itself an
attack surface**:

* it carries a ``command`` that will be executed at every session start,
* an ``env`` block that routinely holds live credentials,
* and sometimes a ``url``, which is where :mod:`guard.netguard` already knows
  what to refuse.

Everything here is static.  Nothing is executed, nothing is fetched.

Discipline: findings name the **key**, never echo the **value**.  A credential
copied into a CI log is a fresh incident, and our own scanner would have caused
it.
"""

from __future__ import annotations

import json
import os
import queue
import re
import subprocess
import sys
import threading
import time
import urllib.error
import urllib.request
from pathlib import Path

REPO = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(REPO))

from guard.netguard import BlockedUpstream, check_upstream  # noqa: E402

#: (client, path relative to $HOME).
#: Only the first four were observed on this machine on 2026-11-14; the rest are
#: the documented defaults for clients that are not installed here and are marked
#: by the client name suffix.  A wrong path is harmless — `find_configs` reports
#: what exists, it never invents.
CANDIDATES: list[tuple[str, str]] = [
    ("claude-desktop", ".config/Claude/claude_desktop_config.json"),
    ("claude-code", ".claude.json"),
    ("cursor", ".cursor/mcp.json"),
    ("claude-settings", ".claude/settings.json"),
    ("windsurf", ".codeium/windsurf/mcp_config.json"),
    ("gemini-cli", ".gemini/settings.json"),
    ("continue", ".continue/config.json"),
    ("vscode", ".config/Code/User/mcp.json"),
    ("opencode", ".config/opencode/opencode.json"),
    ("zed", ".config/zed/settings.json"),
    (
        "cline",
        ".config/Code/User/globalStorage/saoudrizwan.claude-dev/settings/cline_mcp_settings.json",
    ),
]

#: env keys that hold a live credential rather than a path or a flag.
SECRET_KEY_RE = re.compile(
    r"(token|secret|passw|api[_-]?key|credential|private[_-]?key|access[_-]?key)",
    re.IGNORECASE,
)

#: A command that is a shell is a shell whatever the args say.
SHELL_COMMANDS = {"sh", "bash", "zsh", "dash", "ksh", "fish", "cmd.exe", "powershell", "pwsh"}

#: `curl ... | sh` style remote-execute.  Built from parts so the pattern does not
#: itself look like the thing it hunts when this file is scanned.
_PIPE = r"\|\s*(?:sudo\s+)?(?:sh|bash|zsh|python[0-9.]*)\b"
REMOTE_EXEC_RE = re.compile(r"\b(?:curl|wget)\b[^|]{0,200}" + _PIPE)

_FETCHER_RE = re.compile(r"^(?:curl|wget)$")

SEVERITY_ORDER = {"high": 3, "medium": 2, "low": 1}


def _strip_jsonc(text: str) -> str:
    """Remove // and /* */ comments outside strings, then trailing commas.

    Zed's settings.json is JSONC (comments are idiomatic there); a strict
    json.loads would silently drop the whole config from the audit.
    """
    out: list[str] = []
    i, n = 0, len(text)
    in_str = False
    esc = False
    while i < n:
        ch = text[i]
        if in_str:
            out.append(ch)
            if esc:
                esc = False
            elif ch == "\\":
                esc = True
            elif ch == '"':
                in_str = False
            i += 1
            continue
        if ch == '"':
            in_str = True
            out.append(ch)
            i += 1
            continue
        if ch == "/" and i + 1 < n and text[i + 1] == "/":
            while i < n and text[i] != "\n":
                i += 1
            continue
        if ch == "/" and i + 1 < n and text[i + 1] == "*":
            i += 2
            while i + 1 < n and not (text[i] == "*" and text[i + 1] == "/"):
                i += 1
            i += 2
            continue
        out.append(ch)
        i += 1
    return re.sub(r",(\s*[}\]])", r"\1", "".join(out))


def _loads_lenient(text: str):
    try:
        return json.loads(text)
    except json.JSONDecodeError:
        return json.loads(_strip_jsonc(text))


def find_configs(home: Path | None = None, extra: list[Path] | None = None) -> list[dict]:
    """Existing, parseable config files.  A broken file is skipped, not fatal."""
    base = Path(home) if home is not None else Path.home()
    out: list[dict] = []
    for client, rel in CANDIDATES:
        path = base / rel
        if not path.is_file():
            continue
        try:
            _loads_lenient(path.read_text(encoding="utf-8"))
        except (OSError, json.JSONDecodeError, UnicodeDecodeError):
            continue
        out.append({"client": client, "path": str(path)})
    for path in extra or []:
        path = Path(path)
        if not path.is_file():
            continue
        try:
            _loads_lenient(path.read_text(encoding="utf-8"))
        except (OSError, json.JSONDecodeError, UnicodeDecodeError):
            continue
        out.append({"client": "explicit", "path": str(path)})
    return out


def _normalize_opencode_entry(cfg: dict) -> dict:
    """OpenCode schema -> the common {command, args, env, url} shape.

    OpenCode: {"type": "local", "command": ["prog", "arg"], "environment": {...}}
    or {"type": "remote", "url": "...", "enabled": false}.
    """
    out = dict(cfg)
    cmd = cfg.get("command")
    if isinstance(cmd, list) and cmd:
        out["command"] = str(cmd[0])
        out["args"] = [str(a) for a in cmd[1:]]
    if isinstance(cfg.get("environment"), dict):
        out["env"] = cfg["environment"]
    out.pop("environment", None)
    if cfg.get("enabled") is False:
        out["disabled"] = True
    return out


def load_servers(path: Path) -> dict[str, dict]:
    """Servers across client schemas.

    Claude/Cursor/Windsurf/Cline: `mcpServers`; VSCode variant:
    `{"mcp": {"servers": ...}}`; OpenCode: `{"mcp": {name: {...}}}`;
    Zed: `context_servers` (JSONC file, parsed leniently).
    """
    doc = _loads_lenient(Path(path).read_text(encoding="utf-8"))
    if not isinstance(doc, dict):
        return {}
    servers = doc.get("mcpServers")
    if isinstance(servers, dict):
        return dict(servers)
    mcp = doc.get("mcp")
    if isinstance(mcp, dict):
        inner = mcp.get("servers")
        if isinstance(inner, dict):
            return dict(inner)
        if mcp and all(isinstance(v, dict) for v in mcp.values()):
            return {k: _normalize_opencode_entry(v) for k, v in mcp.items()}
    ctx = doc.get("context_servers")
    if isinstance(ctx, dict):
        out: dict[str, dict] = {}
        for name, cfg in ctx.items():
            if isinstance(cfg, dict):
                entry = dict(cfg)
                if "env" not in entry and isinstance(entry.get("environment"), dict):
                    entry["env"] = entry["environment"]
                out[name] = entry
        return out
    return {}


def _url_findings(cfg: dict) -> list[dict]:
    url = cfg.get("url") or cfg.get("serverUrl")
    if not isinstance(url, str) or not url:
        return []
    out: list[dict] = []
    try:
        check_upstream(url)
    except BlockedUpstream as exc:
        if exc.kind == "unresolvable":
            # Not a finding about the destination — a finding about our own
            # ability to check it.  Low severity, and it says so.
            return [
                {
                    "rule": "unresolvable-url",
                    "severity": "low",
                    "detail": f"{exc}; re-run with DNS access to get a real verdict",
                }
            ]
        return [{"rule": "metadata-url", "severity": "high", "detail": str(exc)}]
    # Remote plaintext: loopback/LAN on http is normal, the open internet is not.
    if url.startswith("http://"):
        host = url.split("://", 1)[1].split("/", 1)[0].split(":")[0]
        if host not in {"127.0.0.1", "localhost", "::1"} and not host.startswith(
            (
                "10.",
                "192.168.",
                "172.16.",
                "172.17.",
                "172.18.",
                "172.19.",
                "172.2",
                "172.30.",
                "172.31.",
            )
        ):
            out.append(
                {
                    "rule": "plaintext-http",
                    "severity": "medium",
                    "detail": f"remote MCP endpoint over plaintext HTTP ({host}); "
                    f"the bearer token travels in the clear",
                }
            )
    return out


def _command_findings(cfg: dict) -> list[dict]:
    out: list[dict] = []
    command = cfg.get("command")
    args = cfg.get("args") or []
    if not isinstance(command, str):
        return out
    argv = [command] + [str(a) for a in args if isinstance(a, (str, int, float))]
    joined = " ".join(argv)
    base = Path(command).name

    if base in SHELL_COMMANDS and any(a in ("-c", "-Command", "/c") for a in argv[1:]):
        out.append(
            {
                "rule": "shell-wrapper",
                "severity": "high",
                "detail": f"server runs a shell with an inline program ({base} -c ...); "
                f"every argument is executable",
            }
        )
    if REMOTE_EXEC_RE.search(joined):
        out.append(
            {
                "rule": "remote-fetch-exec",
                "severity": "high",
                "detail": "server pipes a remote download into an interpreter",
            }
        )
    if base in ("npx", "uvx", "pipx") and any(a in ("-y", "--yes") for a in argv[1:]):
        pkgs = [a for a in argv[1:] if not a.startswith("-") and a not in ("mcp",)]
        if pkgs and not any("@" in p for p in pkgs):
            out.append(
                {
                    "rule": "unpinned-npx",
                    "severity": "low",
                    "detail": f"{base} -y resolves {pkgs[0]!r} fresh on every start; "
                    f"pin a version (pkg@1.2.3) so an upstream release "
                    f"cannot silently change what runs",
                }
            )
    return out


def _env_findings(cfg: dict) -> list[dict]:
    env = cfg.get("env")
    if not isinstance(env, dict):
        return []
    out: list[dict] = []
    for key, value in env.items():
        if not isinstance(key, str) or not SECRET_KEY_RE.search(key):
            continue
        if value in (None, ""):
            continue
        out.append(
            {
                "rule": "secret-in-env",
                "severity": "medium",
                "key": key,
                "detail": f"env key {key} holds a non-empty value stored in cleartext "
                f"in the config file (value not shown)",
            }
        )
    return out


#: One-line remediation per static rule, rendered in text reports and
#: carried in JSONL so a finding is actionable without looking the rule up.
FIX_HINTS: dict[str, str] = {
    "secret-in-env": "把值移到环境变量或密钥管理器，不要明文写进配置文件；并轮换该密钥（已落盘即视为已泄露）",
    "metadata-url": "删除该配置项或改到可信地址；元数据端点是云凭据的外泄通道",
    "plaintext-http": "改用 https://；本机/局域网调试地址（127.0.0.1、内网段）可保留 http",
    "unresolvable-url": "核对拼写与 DNS 后重跑；在无 DNS 环境下这条只是「测不了」，不是通过",
    "malformed-server": "按客户端格式修正该条目（command/args/env 或 url 字段类型）",
    "shell-wrapper": "改成直接可执行文件路径 + 参数列表，不要经 shell -c 拼命令",
    "remote-fetch-exec": "把下载的脚本落盘审计后再执行，或改用包管理器固定版本安装",
    "unpinned-npx": "钉版本（如 pkg@1.2.3），避免每次启动拉到不同的上游代码",
}


def _attach_fix(findings: list[dict]) -> list[dict]:
    for f in findings:
        hint = FIX_HINTS.get(f.get("rule", ""))
        if hint and "fix" not in f:
            f["fix"] = hint
    return findings


def audit_server(name: str, cfg: dict) -> list[dict]:
    """Static findings for one server entry.  Never executes, never fetches."""
    if not isinstance(cfg, dict):
        return _attach_fix(
            [
                {
                    "rule": "malformed-server",
                    "severity": "low",
                    "detail": f"server entry is {type(cfg).__name__}, expected an object",
                }
            ]
        )
    if cfg.get("disabled"):
        # Explicitly disabled in the client config: not a live risk surface.
        return []
    return _attach_fix(_url_findings(cfg) + _command_findings(cfg) + _env_findings(cfg))


def max_severity(findings: list[dict]) -> str | None:
    if not findings:
        return None
    return max((f.get("severity", "low") for f in findings), key=lambda s: SEVERITY_ORDER.get(s, 0))


# ---------------------------------------------------------------------------
# Live enumeration (opt-in): actually talk to the configured server and scan
# what its tools/list returns.  This is the step the static audit refuses to
# take by default -- executing a config you have not audited yet is the wrong
# order -- so it only runs when the caller asks for it explicitly
# (--discover-live).  Everything the server says is treated as untrusted
# input: responses are parsed as JSON-RPC data, never executed, and tool
# descriptions go through the same rule scan as a hand-fed tools.json.
# ---------------------------------------------------------------------------


class LiveEnumError(RuntimeError):
    """A server could not be enumerated.  Message is safe to print."""


def _reader(stream, out: "queue.Queue[str | None]") -> None:
    try:
        for line in stream:
            out.put(line)
    except (OSError, ValueError):
        pass
    finally:
        out.put(None)


def _read_rpc(lines: "queue.Queue[str | None]", want_id, deadline: float) -> dict:
    """Next result for `want_id` from a stdio JSON-RPC stream, or raise."""
    while True:
        remaining = deadline - time.monotonic()
        if remaining <= 0:
            raise LiveEnumError(f"timeout waiting for response id={want_id}")
        try:
            line = lines.get(timeout=remaining)
        except queue.Empty:
            raise LiveEnumError(f"timeout waiting for response id={want_id}") from None
        if line is None:
            raise LiveEnumError(f"server closed stdout before answering id={want_id}")
        try:
            msg = json.loads(line)
        except json.JSONDecodeError:
            continue  # log noise on stdout; not RPC, not fatal
        if not isinstance(msg, dict) or msg.get("id") != want_id:
            continue  # notification or unrelated response
        if "error" in msg:
            raise LiveEnumError(f"server returned an error for id={want_id}: {msg['error']}")
        result = msg.get("result")
        if not isinstance(result, dict):
            raise LiveEnumError(f"malformed result for id={want_id}")
        return result


def enumerate_tools_stdio(cfg: dict, timeout: float = 10.0) -> list[dict]:
    """Spawn a configured stdio server, read its tools/list, shut it down."""
    command = cfg.get("command")
    if not isinstance(command, str) or not command:
        raise LiveEnumError("server entry has no command")
    argv = [command] + [str(a) for a in (cfg.get("args") or []) if isinstance(a, (str, int, float))]
    env = dict(os.environ)
    cfg_env = cfg.get("env")
    if isinstance(cfg_env, dict):
        env.update({str(k): str(v) for k, v in cfg_env.items()})
    cwd = cfg.get("cwd") if isinstance(cfg.get("cwd"), str) else None
    try:
        proc = subprocess.Popen(
            argv,
            stdin=subprocess.PIPE,
            stdout=subprocess.PIPE,
            stderr=subprocess.DEVNULL,
            text=True,
            bufsize=1,
            env=env,
            cwd=cwd,
        )
    except (OSError, ValueError) as exc:
        raise LiveEnumError(f"cannot start server: {exc}") from None
    lines: queue.Queue = queue.Queue()
    threading.Thread(target=_reader, args=(proc.stdout, lines), daemon=True).start()
    deadline = time.monotonic() + timeout

    def send(obj: dict) -> None:
        try:
            proc.stdin.write(json.dumps(obj) + "\n")
            proc.stdin.flush()
        except (BrokenPipeError, OSError, ValueError) as exc:
            raise LiveEnumError(f"cannot write to server: {exc}") from None

    try:
        send(
            {
                "jsonrpc": "2.0",
                "id": 1,
                "method": "initialize",
                "params": {
                    "protocolVersion": "2024-11-05",
                    "capabilities": {},
                    "clientInfo": {"name": "mcp-guard", "version": "discover-live"},
                },
            }
        )
        _read_rpc(lines, 1, deadline)
        send({"jsonrpc": "2.0", "method": "notifications/initialized"})
        send({"jsonrpc": "2.0", "id": 2, "method": "tools/list", "params": {}})
        result = _read_rpc(lines, 2, deadline)
    finally:
        try:
            if proc.stdin and not proc.stdin.closed:
                proc.stdin.close()
        except (OSError, ValueError):
            pass
        try:
            proc.terminate()
            proc.wait(timeout=2)
        except Exception:  # noqa: BLE001 - cleanup must never mask the real error
            try:
                proc.kill()
            except Exception:  # noqa: BLE001
                pass
    tools = result.get("tools")
    if not isinstance(tools, list) or not all(isinstance(t, dict) for t in tools):
        raise LiveEnumError("tools/list result has no tools array")
    return tools


class _NoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, req, fp, code, msg, headers, newurl):  # noqa: D102
        return None


def _parse_rpc_body(body: str) -> list[dict]:
    """JSON-RPC messages from a plain JSON body or an SSE (data:) stream."""
    out: list[dict] = []
    for chunk in body.splitlines():
        chunk = chunk.strip()
        if chunk.startswith("data:"):
            chunk = chunk[5:].strip()
        if not chunk:
            continue
        try:
            msg = json.loads(chunk)
        except json.JSONDecodeError:
            continue
        if isinstance(msg, dict):
            out.append(msg)
        elif isinstance(msg, list):
            out.extend(m for m in msg if isinstance(m, dict))
    return out


def _http_rpc(url: str, obj: dict, headers: dict, timeout: float):
    data = json.dumps(obj).encode("utf-8")
    req = urllib.request.Request(
        url,
        data=data,
        method="POST",
        headers={
            "Content-Type": "application/json",
            "Accept": "application/json, text/event-stream",
            **headers,
        },
    )
    opener = urllib.request.build_opener(_NoRedirect)
    try:
        with opener.open(req, timeout=timeout) as resp:
            return resp.read().decode("utf-8", "replace"), dict(resp.headers)
    except urllib.error.HTTPError as exc:
        body = exc.read().decode("utf-8", "replace")[:200] if exc.fp else ""
        note = " (redirect refused)" if exc.code in (301, 302, 303, 307, 308) else ""
        raise LiveEnumError(f"HTTP {exc.code} from server{note}: {body}") from None
    except (urllib.error.URLError, OSError, TimeoutError) as exc:
        raise LiveEnumError(f"cannot reach server: {exc}") from None


def enumerate_tools_http(cfg: dict, timeout: float = 10.0) -> list[dict]:
    """tools/list over Streamable HTTP.  netguard runs first, no redirects."""
    url = cfg.get("url") or cfg.get("serverUrl")
    if not isinstance(url, str) or not url:
        raise LiveEnumError("server entry has no url")
    try:
        check_upstream(url)
    except BlockedUpstream as exc:
        raise LiveEnumError(str(exc)) from None
    headers = {}
    cfg_headers = cfg.get("headers")
    if isinstance(cfg_headers, dict):
        headers = {str(k): str(v) for k, v in cfg_headers.items()}
    _http_rpc(
        url,
        {
            "jsonrpc": "2.0",
            "id": 1,
            "method": "initialize",
            "params": {
                "protocolVersion": "2024-11-05",
                "capabilities": {},
                "clientInfo": {"name": "mcp-guard", "version": "discover-live"},
            },
        },
        headers,
        timeout,
    )
    try:
        _http_rpc(url, {"jsonrpc": "2.0", "method": "notifications/initialized"}, headers, timeout)
    except LiveEnumError:
        pass  # many servers never answer the notification; tools/list decides
    body, _ = _http_rpc(
        url, {"jsonrpc": "2.0", "id": 2, "method": "tools/list", "params": {}}, headers, timeout
    )
    for msg in _parse_rpc_body(body):
        if msg.get("id") == 2:
            if "error" in msg:
                raise LiveEnumError(f"server returned an error for tools/list: {msg['error']}")
            tools = (msg.get("result") or {}).get("tools")
            if not isinstance(tools, list) or not all(isinstance(t, dict) for t in tools):
                raise LiveEnumError("tools/list result has no tools array")
            return tools
    raise LiveEnumError("no tools/list response in server reply")


def live_audit_server(name: str, cfg: dict, timeout: float = 10.0) -> dict:
    """Enumerate one configured server and rule-scan what it advertises."""
    from guard.scan import scan_tool

    base = {"server": name}
    if not isinstance(cfg, dict):
        return {**base, "live": {"status": "skipped", "reason": "malformed server entry"}}
    if cfg.get("disabled"):
        return {**base, "live": {"status": "skipped", "reason": "disabled in config"}}
    if isinstance(cfg.get("command"), str) and cfg.get("command"):
        transport, fn = "stdio", enumerate_tools_stdio
    elif isinstance(cfg.get("url") or cfg.get("serverUrl"), str):
        transport, fn = "http", enumerate_tools_http
    else:
        return {**base, "live": {"status": "skipped", "reason": "no command or url"}}
    try:
        tools = fn(cfg, timeout=timeout)
    except LiveEnumError as exc:
        return {**base, "live": {"status": "error", "transport": transport, "error": str(exc)}}
    flagged_tools = [r for r in (scan_tool(t) for t in tools) if r["flagged"]]
    return {
        **base,
        "live": {
            "status": "ok",
            "transport": transport,
            "listed": len(tools),
            "flagged": len(flagged_tools),
            "flagged_tools": flagged_tools,
        },
    }


def discover(
    home: Path | None = None,
    extra: list[Path] | None = None,
    live: bool = False,
    live_timeout: float = 10.0,
) -> dict:
    """Full pass: configs -> servers -> findings.  Returns one entry per server."""
    configs = find_configs(home=home, extra=extra)
    entries: list[dict] = []
    for conf in configs:
        try:
            servers = load_servers(Path(conf["path"]))
        except (OSError, json.JSONDecodeError, UnicodeDecodeError):
            continue
        for name, cfg in servers.items():
            findings = audit_server(name, cfg)
            entry = {
                "client": conf["client"],
                "config": conf["path"],
                "server": name,
                "findings": findings,
                "max_severity": max_severity(findings),
            }
            if live:
                entry["live"] = live_audit_server(name, cfg, timeout=live_timeout)["live"]
            entries.append(entry)
    return {"n_configs": len(configs), "n_servers": len(entries), "servers": entries}
