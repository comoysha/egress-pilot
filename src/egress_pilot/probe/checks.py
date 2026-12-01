"""Protocol-level single-shot health checks with stage-attributed failure diagnostics."""
from __future__ import annotations

import dataclasses
import os
import re
import shlex
import socket
import ssl
import subprocess
import time
from pathlib import Path
from typing import Any
from urllib.parse import urlsplit

import yaml

USER_AGENT = "egress-pilot-probe/0.1"
_ENV_REF_RE = re.compile(r"\$\{([A-Za-z_][A-Za-z0-9_]*)\}")

SOCKS5_REPLY = {
    1: "general SOCKS server failure",
    2: "connection not allowed by ruleset",
    3: "network unreachable",
    4: "host unreachable",
    5: "connection refused",
    6: "TTL expired",
    7: "command not supported",
    8: "address type not supported",
}


@dataclasses.dataclass
class CheckResult:
    """Outcome of a single protocol check."""

    key: str
    name: str
    ok: bool
    summary: str
    detail: str = ""
    latency_ms: int = 0
    stage: str = ""
    hint: str = ""

    def line(self) -> str:
        """Render a concise single-line alert summary."""
        mark = "OK" if self.ok else "FAIL"
        body = self.summary
        if self.detail:
            body = f"{body} ({self.detail})"
        stage_tag = f" [{self.stage}]" if (not self.ok and self.stage) else ""
        return f"[{mark}]{stage_tag} {self.name}: {body}"


class CheckError(Exception):
    """Raised when a check fails at a specific protocol stage."""

    def __init__(self, stage: str, message: str) -> None:
        super().__init__(message)
        self.stage = stage
        self.message = message


def _deadline(timeout: float) -> float:
    return time.monotonic() + timeout


def _remaining(deadline: float) -> float:
    left = deadline - time.monotonic()
    if left <= 0:
        raise CheckError("data", "timeout")
    return left


def _send(sock: socket.socket, data: bytes, deadline: float, stage: str) -> None:
    try:
        sock.settimeout(_remaining(deadline))
        sock.sendall(data)
    except (socket.timeout, TimeoutError) as exc:
        raise CheckError(stage, "timeout sending to peer") from exc
    except OSError as exc:
        raise CheckError(stage, f"send failed: {exc.strerror or type(exc).__name__}") from exc


def _recv_exact(sock: socket.socket, n: int, deadline: float, stage: str = "data") -> bytes:
    buf = b""
    while len(buf) < n:
        try:
            sock.settimeout(_remaining(deadline))
            chunk = sock.recv(n - len(buf))
        except (socket.timeout, TimeoutError) as exc:
            raise CheckError(stage, "timeout waiting for peer") from exc
        except OSError as exc:
            raise CheckError(stage, f"read failed: {exc.strerror or type(exc).__name__}") from exc
        if not chunk:
            raise CheckError(stage, "connection closed by peer")
        buf += chunk
    return buf


def _tcp_connect(host: str, port: int, deadline: float) -> socket.socket:
    if not host or port <= 0:
        raise CheckError("connect", "host or port not configured")
    try:
        sock = socket.create_connection((host, port), timeout=_remaining(deadline))
    except socket.gaierror as exc:
        raise CheckError("connect", f"DNS resolution failed for {host}") from exc
    except (socket.timeout, TimeoutError) as exc:
        raise CheckError("connect", f"connect timeout {host}:{port}") from exc
    except OSError as exc:
        raise CheckError("connect", f"cannot connect {host}:{port} ({exc.strerror or type(exc).__name__})") from exc
    sock.setsockopt(socket.IPPROTO_TCP, socket.TCP_NODELAY, 1)
    return sock


def _socks5_handshake(sock: socket.socket, user: str, password: str, deadline: float) -> None:
    """Perform RFC 1928 method negotiation and optional username/password sub-negotiation."""
    if user:
        _send(sock, b"\x05\x02\x00\x02", deadline, "auth")
    else:
        _send(sock, b"\x05\x01\x00", deadline, "auth")

    version, method = _recv_exact(sock, 2, deadline, "auth")
    if version != 5:
        raise CheckError("auth", f"not a SOCKS5 service (version={version})")
    if method == 0xFF:
        raise CheckError("auth", "proxy rejected all authentication methods")
    if method == 0x02:
        if not user:
            raise CheckError("auth", "proxy requires credentials but none configured")
        u = user.encode("utf-8")
        p = password.encode("utf-8")
        _send(sock, b"\x01" + bytes([len(u)]) + u + bytes([len(p)]) + p, deadline, "auth")
        _, status = _recv_exact(sock, 2, deadline, "auth")
        if status != 0:
            raise CheckError("auth", "username/password rejected")


def _socks5_connect(sock: socket.socket, host: str, port: int, deadline: float) -> None:
    h = host.encode("utf-8")
    _send(sock, b"\x05\x01\x00\x03" + bytes([len(h)]) + h + port.to_bytes(2, "big"), deadline, "request")
    _version, reply, _, atyp = _recv_exact(sock, 4, deadline, "request")
    if reply != 0:
        raise CheckError("request", f"CONNECT rejected: {SOCKS5_REPLY.get(reply, f'code={reply}')}")
    if atyp == 1:
        _recv_exact(sock, 4, deadline, "request")
    elif atyp == 3:
        _recv_exact(sock, _recv_exact(sock, 1, deadline, "request")[0], deadline, "request")
    elif atyp == 4:
        _recv_exact(sock, 16, deadline, "request")
    _recv_exact(sock, 2, deadline, "request")


def _read_status_line(sock: socket.socket, deadline: float, timeout: float) -> int:
    buf = b""
    while b"\r\n" not in buf:
        try:
            sock.settimeout(_remaining(deadline))
            chunk = sock.recv(512)
        except (socket.timeout, TimeoutError) as exc:
            raise CheckError(
                "data", f"auth and CONNECT succeeded, but zero bytes received within {timeout:.0f}s"
            ) from exc
        except OSError as exc:
            raise CheckError("data", f"read failed: {exc.strerror or type(exc).__name__}") from exc
        if not chunk:
            raise CheckError("data", "auth and CONNECT succeeded, but peer closed immediately")
        buf += chunk
        if len(buf) > 8192:
            break
    head = buf.split(b"\r\n", 1)[0].decode("latin-1", "replace")
    parts = head.split(" ")
    if len(parts) < 2 or not parts[1].isdigit():
        raise CheckError("data", f"non-HTTP response: {head[:60]}")
    return int(parts[1])


def _http_get_over(sock: socket.socket, url: str, deadline: float, timeout: float) -> tuple[int, str]:
    parts = urlsplit(url)
    host = parts.hostname or ""
    path = parts.path or "/"
    if parts.query:
        path += "?" + parts.query

    if parts.scheme == "https":
        try:
            ctx = ssl.create_default_context()
            sock.settimeout(_remaining(deadline))
            sock = ctx.wrap_socket(sock, server_hostname=host)
        except (socket.timeout, TimeoutError) as exc:
            raise CheckError("data", "TLS handshake timeout") from exc
        except ssl.SSLError as exc:
            raise CheckError("data", f"TLS handshake failed: {exc.reason or type(exc).__name__}") from exc

    req = (
        f"GET {path} HTTP/1.1\r\n"
        f"Host: {host}\r\n"
        f"User-Agent: {USER_AGENT}\r\n"
        f"Accept: */*\r\n"
        f"Connection: close\r\n\r\n"
    ).encode("utf-8")
    _send(sock, req, deadline, "data")
    status = _read_status_line(sock, deadline, timeout)
    return status, host


def _run_tcp(check: "Check", deadline: float) -> tuple[str, str]:
    sock = _tcp_connect(check.host, check.port, deadline)
    sock.close()
    return "reachable", f"{check.host}:{check.port}"


def _run_socks5_http(check: "Check", deadline: float) -> tuple[str, str]:
    parts = urlsplit(check.url)
    target_host = parts.hostname or ""
    target_port = parts.port or (443 if parts.scheme == "https" else 80)

    sock = _tcp_connect(check.host, check.port, deadline)
    try:
        _socks5_handshake(sock, check.username, check.password, deadline)
        _socks5_connect(sock, target_host, target_port, deadline)
        status, _ = _http_get_over(sock, check.url, deadline, check.timeout)
    finally:
        try:
            sock.close()
        except OSError:
            pass

    detail = f"HTTP {status} via {check.host}:{check.port}"
    if check.expect_status and status not in check.expect_status:
        raise CheckError("data", f"HTTP {status}, expected {'/'.join(map(str, check.expect_status))}")
    return "ok", detail


_REQUESTS_ERRORS = (
    ("ConnectTimeout", "connect", "connect timeout"),
    ("ProxyError", "connect", "proxy unreachable"),
    ("SSLError", "request", "TLS handshake failed"),
    ("ReadTimeout", "data", "read timeout after connect"),
    ("ConnectionError", "connect", "connection failed"),
    ("TooManyRedirects", "data", "too many redirects"),
)


def _classify_requests_error(exc: Exception) -> tuple[str, str]:
    name = type(exc).__name__
    for key, stage, text in _REQUESTS_ERRORS:
        if key.lower() in name.lower():
            return stage, f"{text} ({name})"
    return "data", f"{name}: {str(exc)[:80]}"


def _run_http(check: "Check", deadline: float) -> tuple[str, str]:
    import requests

    session = requests.Session()
    session.trust_env = False
    try:
        resp = session.get(
            check.url,
            timeout=max(0.5, _remaining(deadline)),
            headers={"User-Agent": USER_AGENT},
            allow_redirects=False,
        )
    except Exception as exc:  # noqa: BLE001
        stage, msg = _classify_requests_error(exc)
        raise CheckError(stage, msg) from exc

    detail = f"HTTP {resp.status_code}"
    if check.expect_status and resp.status_code not in check.expect_status:
        raise CheckError(
            "data",
            f"HTTP {resp.status_code}, expected {'/'.join(map(str, check.expect_status))}",
        )
    return "ok", detail


def _run_http_proxy(check: "Check", deadline: float) -> tuple[str, str]:
    import requests

    session = requests.Session()
    session.trust_env = False
    proxies = {"http": check.proxy, "https": check.proxy}
    try:
        resp = session.get(
            check.url,
            proxies=proxies,
            timeout=max(0.5, _remaining(deadline)),
            headers={"User-Agent": USER_AGENT},
            allow_redirects=False,
        )
    except Exception as exc:  # noqa: BLE001
        stage, msg = _classify_requests_error(exc)
        raise CheckError(stage, msg) from exc

    detail = f"HTTP {resp.status_code} via {check.proxy}"
    if check.expect_status and resp.status_code not in check.expect_status:
        raise CheckError(
            "data",
            f"HTTP {resp.status_code}, expected {'/'.join(map(str, check.expect_status))}",
        )
    return "ok", detail


def _run_cmd(check: "Check", deadline: float) -> tuple[str, str]:
    argv = shlex.split(check.command)
    timeout = max(0.5, _remaining(deadline))
    try:
        proc = subprocess.run(argv, capture_output=True, text=True, timeout=timeout, check=False)
    except subprocess.TimeoutExpired as exc:
        raise CheckError("data", f"command timeout ({timeout:.0f}s)") from exc
    except OSError as exc:
        raise CheckError("connect", f"cannot run command: {exc.strerror or type(exc).__name__}") from exc

    if proc.returncode != 0:
        msg = (proc.stderr or proc.stdout or "").strip().splitlines()
        raise CheckError("data", f"exit {proc.returncode}" + (f": {msg[0][:80]}" if msg else ""))
    return "exit 0", check.command


_RUNNERS = {
    "tcp": _run_tcp,
    "http": _run_http,
    "http_proxy": _run_http_proxy,
    "socks5_http": _run_socks5_http,
    "cmd": _run_cmd,
}


@dataclasses.dataclass
class Check:
    """Declarative health probe specification."""

    key: str
    name: str
    kind: str
    alert: bool = True
    hint: str = ""
    host: str = ""
    port: int = 0
    username: str = ""
    password: str = ""
    url: str = ""
    proxy: str = ""
    expect_status: tuple[int, ...] = ()
    timeout: float = 15.0
    command: str = ""

    def run(self) -> CheckResult:
        """Execute check with bounded deadline and return stage-attributed result."""
        runner = _RUNNERS.get(self.kind)
        if runner is None:
            return CheckResult(self.key, self.name, False, f"unknown check kind: {self.kind}", stage="connect")

        started = time.monotonic()
        deadline = _deadline(self.timeout)
        try:
            summary, detail = runner(self, deadline)
        except CheckError as exc:
            return CheckResult(
                self.key,
                self.name,
                False,
                exc.message,
                latency_ms=int((time.monotonic() - started) * 1000),
                stage=exc.stage,
                hint=self.hint,
            )
        except Exception as exc:  # noqa: BLE001
            return CheckResult(
                self.key,
                self.name,
                False,
                f"probe error: {type(exc).__name__}: {str(exc)[:80]}",
                latency_ms=int((time.monotonic() - started) * 1000),
                stage="data",
                hint=self.hint,
            )
        return CheckResult(
            self.key,
            self.name,
            True,
            summary,
            detail=detail,
            latency_ms=int((time.monotonic() - started) * 1000),
        )


@dataclasses.dataclass
class ProbeSettings:
    """Runtime scheduler and notification settings for probe runner."""

    interval_seconds: int = 60
    fail_threshold: int = 3
    recover_threshold: int = 2
    state_dir: Path = Path("./state")
    webhook_type: str = "generic"
    webhook_url: str = ""
    failover_log_dir: Path | None = None


@dataclasses.dataclass
class ProbeConfig:
    """Loaded probe target list and runtime settings."""

    settings: ProbeSettings
    checks: list[Check]
    alert_keys: list[str]


def _resolve_env_placeholders(value: Any, env: dict[str, str]) -> Any:
    if isinstance(value, str):
        return _ENV_REF_RE.sub(lambda m: env.get(m.group(1), ""), value)
    if isinstance(value, list):
        return [_resolve_env_placeholders(item, env) for item in value]
    if isinstance(value, dict):
        return {k: _resolve_env_placeholders(v, env) for k, v in value.items()}
    return value


def load_probe_config(path: Path, env: dict[str, str] | None = None) -> ProbeConfig:
    """Load declarative targets YAML and resolve environment variable references."""
    raw = yaml.safe_load(path.read_text(encoding="utf-8")) or {}
    if not isinstance(raw, dict):
        raise ValueError(f"Probe config must be a YAML mapping: {path}")

    resolved_env = dict(os.environ if env is None else env)
    data = _resolve_env_placeholders(raw, resolved_env)
    base_dir = path.resolve().parent

    s_raw = data.get("settings") or {}
    raw_state = Path(str(s_raw.get("state_dir") or "./state"))
    state_dir = raw_state if raw_state.is_absolute() else (base_dir / raw_state).resolve()

    raw_flog = str(s_raw.get("failover_log_dir") or "").strip()
    failover_log_dir: Path | None = None
    if raw_flog:
        fp = Path(raw_flog)
        failover_log_dir = fp if fp.is_absolute() else (base_dir / fp).resolve()

    webhook_url = str(s_raw.get("webhook_url") or resolved_env.get("EGRESS_WEBHOOK_URL") or "").strip()
    webhook_type = str(
        s_raw.get("webhook_type") or resolved_env.get("EGRESS_WEBHOOK_TYPE") or "generic"
    ).strip().lower()

    settings = ProbeSettings(
        interval_seconds=max(1, int(s_raw.get("interval_seconds", 60))),
        fail_threshold=max(1, int(s_raw.get("fail_threshold", 3))),
        recover_threshold=max(1, int(s_raw.get("recover_threshold", 2))),
        state_dir=state_dir,
        webhook_type=webhook_type,
        webhook_url=webhook_url,
        failover_log_dir=failover_log_dir,
    )

    checks: list[Check] = []
    alert_keys: list[str] = []
    for item in data.get("checks") or []:
        if not isinstance(item, dict):
            continue
        expect = tuple(int(x) for x in (item.get("expect_status") or []))
        is_alert = bool(item.get("alert", True))
        chk = Check(
            key=str(item["key"]),
            name=str(item.get("name") or item["key"]),
            kind=str(item["kind"]),
            alert=is_alert,
            hint=str(item.get("hint") or ""),
            host=str(item.get("host") or ""),
            port=int(item.get("port") or 0),
            username=str(item.get("username") or ""),
            password=str(item.get("password") or ""),
            url=str(item.get("url") or ""),
            proxy=str(item.get("proxy") or ""),
            expect_status=expect,
            timeout=float(item.get("timeout") or 15.0),
            command=str(item.get("command") or ""),
        )
        checks.append(chk)
        if is_alert:
            alert_keys.append(chk.key)

    return ProbeConfig(settings=settings, checks=checks, alert_keys=alert_keys)
