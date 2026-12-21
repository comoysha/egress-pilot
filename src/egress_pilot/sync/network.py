"""TUN-bypass physical-NIC network helpers: interface detection, pure-IP DoH, direct curl fetch, and TCP RTT probing."""
from __future__ import annotations

import datetime as dt
import ipaddress
import json
import os
import re
import socket
import struct
import subprocess
import sys
import tempfile
import time
import urllib.parse
from typing import Any, Callable

DEFAULT_USER_AGENT = "clash-verge/v1.7.7"

# macOS IP_BOUND_IF socket option number (netinet/in.h)
IP_BOUND_IF = 25
# Linux SO_BINDTODEVICE socket option number (asm-generic/socket.h)
SO_BINDTODEVICE = getattr(socket, "SO_BINDTODEVICE", 25)

# Virtual/tunnel interface prefixes skipped when detecting physical egress NICs.
VIRTUAL_IFACE_PREFIXES = (
    "lo",
    "utun",
    "bridge",
    "awdl",
    "llw",
    "ap",
    "anpi",
    "gif",
    "stf",
    "vlan",
    "p2p",
    "ipsec",
    "tun",
    "tap",
    "docker",
    "br-",
    "veth",
    "virbr",
    "tailscale",
    "wg",
    "zt",
)

# Standard pure-IP DoH endpoints (avoiding DNS interception by local TUN/fake-ip).
DOH_ENDPOINTS: tuple[tuple[str, str | None], ...] = (
    ("https://1.1.1.1/dns-query", None),
    ("https://223.5.5.5/resolve", None),
    ("https://1.12.12.12/resolve", None),
)

PRIORITY_KEYWORDS = (
    "bgp",
    "iepl",
    "iplc",
    "direct",
    "primary",
    "hk",
    "sg",
    "jp",
    "us",
    "eu",
)

_FAKE_IP_NET = ipaddress.IPv4Network("198.18.0.0/15")
_TAILSCALE_CGNAT_NET = ipaddress.IPv4Network("100.64.0.0/10")


def is_virtual_iface(name: str) -> bool:
    """Return True if an interface name looks like a loopback/TUN/virtual adapter."""
    cleaned = (name or "").strip().lower()
    if not cleaned:
        return True
    return any(cleaned.startswith(prefix) for prefix in VIRTUAL_IFACE_PREFIXES)


def is_usable_ipv4(ip_str: str) -> bool:
    """Return True for routable non-fake-ip IPv4 addresses."""
    try:
        ip = ipaddress.IPv4Address(ip_str.strip())
    except ValueError:
        return False
    if ip.is_loopback or ip.is_link_local or ip.is_unspecified or ip.is_multicast:
        return False
    if ip in _FAKE_IP_NET:
        return False
    return True


def is_physical_lan_ipv4(ip_str: str) -> bool:
    """Return True for physical interface IPv4 addresses (excluding fake-ip and Tailscale CGNAT)."""
    if not is_usable_ipv4(ip_str):
        return False
    ip = ipaddress.IPv4Address(ip_str.strip())
    if ip in _TAILSCALE_CGNAT_NET:
        return False
    return True


def is_ipv4_literal(host: str) -> bool:
    try:
        ipaddress.IPv4Address(host.strip())
        return True
    except ValueError:
        return False


# --------------------------------------------------------------------------- Physical NIC detection

def parse_route_interface(output: str) -> str | None:
    """Parse macOS `route -n get default` output for its egress interface."""
    m = re.search(r"^\s*interface:\s*(\S+)", output, flags=re.MULTILINE)
    return m.group(1).strip() if m else None


def parse_netstat_default_ifaces(output: str) -> list[str]:
    """Parse macOS `netstat -rn -f inet` output for non-virtual default route interfaces."""
    ifaces: list[str] = []
    for line in output.splitlines():
        parts = line.split()
        if len(parts) >= 4 and parts[0] == "default":
            iface = parts[3]
            if not is_virtual_iface(iface) and iface not in ifaces:
                ifaces.append(iface)
    return ifaces


def parse_ifconfig_candidates(output: str) -> list[str]:
    """Parse BSD/macOS `ifconfig -u` output for UP+RUNNING physical interfaces with usable IPv4."""
    current: str | None = None
    flags = ""
    candidates: list[str] = []
    for line in output.splitlines():
        hdr = re.match(r"^([a-zA-Z0-9._-]+):\s+flags=\d+<([^>]*)>", line)
        if hdr:
            current = hdr.group(1)
            flags = hdr.group(2)
            continue
        if not current or is_virtual_iface(current):
            continue
        if "UP" not in flags or "RUNNING" not in flags:
            continue
        ip_match = re.match(r"^\s+inet\s+(\d+\.\d+\.\d+\.\d+)\s+", line)
        if ip_match and is_physical_lan_ipv4(ip_match.group(1)):
            if current not in candidates:
                candidates.append(current)

    def sort_key(name: str) -> tuple[int, str]:
        if name == "en0":
            return (0, name)
        if name == "en1":
            return (1, name)
        if name.startswith("en"):
            return (2, name)
        return (3, name)

    candidates.sort(key=sort_key)
    return candidates


def parse_linux_ip_route_default(output: str) -> list[str]:
    """Parse Linux `ip -4 route show default` output for non-virtual interfaces."""
    ifaces: list[str] = []
    for line in output.splitlines():
        m = re.search(r"\bdev\s+(\S+)", line)
        if m:
            iface = m.group(1).strip()
            if not is_virtual_iface(iface) and iface not in ifaces:
                ifaces.append(iface)
    return ifaces


def parse_linux_ip_addr_candidates(output: str) -> list[str]:
    """Parse Linux `ip -4 -o addr show up` output for physical interfaces with usable IPv4."""
    candidates: list[str] = []
    for line in output.splitlines():
        # Format: "2: eth0    inet 192.168.1.10/24 brd ..."
        m = re.match(r"^\d+:\s+([^\s:@]+)(?:@\S+)?\s+inet\s+(\d+\.\d+\.\d+\.\d+)/\d+", line.strip())
        if not m:
            continue
        iface, ip_str = m.group(1), m.group(2)
        if is_virtual_iface(iface):
            continue
        if is_physical_lan_ipv4(ip_str) and iface not in candidates:
            candidates.append(iface)

    def sort_key(name: str) -> tuple[int, str]:
        if name.startswith(("eth", "enp", "eno", "ens")):
            return (0, name)
        if name.startswith(("wlan", "wlp")):
            return (1, name)
        return (2, name)

    candidates.sort(key=sort_key)
    return candidates


def detect_physical_interface(
    override: str | None = None,
    *,
    runner: Callable[[list[str]], str] | None = None,
    platform_name: str | None = None,
) -> str:
    """Detect an active physical egress interface, skipping TUN/loopback/virtual adapters."""
    env_override = (
        override
        or os.environ.get("EGRESS_PILOT_SYNC_INTERFACE")
        or os.environ.get("SUBSCRIPTION_INTERFACE")
        or ""
    ).strip()
    if env_override:
        return env_override

    plat = (platform_name or sys.platform).lower()

    def run_cmd(cmd: list[str]) -> str:
        if runner is not None:
            return runner(cmd)
        try:
            proc = subprocess.run(cmd, capture_output=True, text=True, timeout=5, check=False)
            return proc.stdout or ""
        except OSError:
            return ""

    if plat.startswith("linux"):
        route_ifaces = parse_linux_ip_route_default(run_cmd(["ip", "-4", "route", "show", "default"]))
        if route_ifaces:
            return route_ifaces[0]
        addr_ifaces = parse_linux_ip_addr_candidates(run_cmd(["ip", "-4", "-o", "addr", "show", "up"]))
        if addr_ifaces:
            return addr_ifaces[0]
    else:
        route_iface = parse_route_interface(run_cmd(["route", "-n", "get", "default"]))
        if route_iface and not is_virtual_iface(route_iface):
            return route_iface

        netstat_ifaces = parse_netstat_default_ifaces(run_cmd(["netstat", "-rn", "-f", "inet"]))
        if netstat_ifaces:
            return netstat_ifaces[0]

        candidates = parse_ifconfig_candidates(run_cmd(["ifconfig", "-u"]))
        if candidates:
            return candidates[0]

    raise RuntimeError(
        "Unable to auto-detect an active physical egress interface; "
        "set --interface or EGRESS_PILOT_SYNC_INTERFACE"
    )


# --------------------------------------------------------------------------- Pure-IP DoH & direct fetch

def parse_doh_answer(payload_text: str) -> str | None:
    """Extract the first usable non-fake-ip IPv4 A record from a DoH JSON response."""
    try:
        data = json.loads(payload_text)
    except json.JSONDecodeError:
        return None
    answers = data.get("Answer") or []
    if not isinstance(answers, list):
        return None
    for ans in answers:
        if not isinstance(ans, dict):
            continue
        if ans.get("type") == 1:
            ip = str(ans.get("data", "")).strip()
            if is_usable_ipv4(ip):
                return ip
    return None


def _is_curl_interface_bind_error(returncode: int, stderr: str) -> bool:
    """Detect curl failures caused by OS interface binding (e.g. Linux non-root SO_BINDTODEVICE)."""
    if returncode == 45:  # CURLE_INTERFACE_FAILED
        return True
    if returncode == 0:
        return False
    low = (stderr or "").lower()
    return any(
        tok in low
        for tok in (
            "so_bindtodevice",
            "operation not permitted",
            "permission denied",
            "failed setting interface",
            "could not bind",
            "bind to interface",
            "cannot bind",
        )
    )


def _strip_interface_flag(cmd: list[str]) -> list[str]:
    out: list[str] = []
    skip_next = False
    for token in cmd:
        if skip_next:
            skip_next = False
            continue
        if token == "--interface":
            skip_next = True
            continue
        out.append(token)
    return out


def _run_curl_with_iface_fallback(
    cmd: list[str],
    timeout: float,
    *,
    iface: str,
    runner: Callable[[list[str], float], subprocess.CompletedProcess[str]] | None = None,
    prefer_unbound: bool = False,
) -> tuple[subprocess.CompletedProcess[str], str, str | None]:
    def _exec(argv: list[str]) -> subprocess.CompletedProcess[str]:
        if runner is not None:
            return runner(argv, timeout)
        return subprocess.run(argv, capture_output=True, text=True, timeout=timeout, check=False)

    if prefer_unbound:
        return _exec(_strip_interface_flag(cmd)), "unbound_fallback", None

    proc = _exec(cmd)
    if _is_curl_interface_bind_error(proc.returncode, proc.stderr or ""):
        stderr_lines = (proc.stderr or "").strip().splitlines()
        detail = stderr_lines[-1] if stderr_lines else f"curl exit {proc.returncode}"
        warning = (
            f"curl --interface {iface} failed ({detail}); fell back to unbound curl "
            f"(on Linux, SO_BINDTODEVICE requires root or CAP_NET_RAW)"
        )
        retry_proc = _exec(_strip_interface_flag(cmd))
        return retry_proc, "unbound_fallback", warning
    return proc, "interface_bound", None


def resolve_doh_with_meta(
    host: str,
    iface: str,
    *,
    timeout: float = 6.0,
    endpoints: tuple[tuple[str, str | None], ...] = DOH_ENDPOINTS,
    runner: Callable[[list[str], float], subprocess.CompletedProcess[str]] | None = None,
    prefer_unbound: bool = False,
) -> tuple[str | None, dict[str, Any]]:
    """Resolve an A record via pure-IP HTTPS DoH, returning (ip, metadata) with fallback details."""
    clean_host = host.strip().strip("[]")
    meta: dict[str, Any] = {
        "curl_bind_mode": "unbound_fallback" if prefer_unbound else "interface_bound",
        "curl_bind_warning": None,
        "error": None,
    }
    if not clean_host:
        meta["error"] = "empty hostname"
        return None, meta
    if is_ipv4_literal(clean_host):
        if is_usable_ipv4(clean_host):
            return clean_host, meta
        meta["error"] = f"unusable IPv4 literal: {clean_host}"
        return None, meta

    last_error: str | None = None
    unbound = prefer_unbound

    for base_url, resolve_pin in endpoints:
        query_url = f"{base_url}?name={urllib.parse.quote(clean_host)}&type=A"
        cmd = [
            "curl",
            "-sS",
            "--noproxy",
            "*",
            "--interface",
            iface,
            "--max-time",
            str(max(2, int(round(timeout)))),
            "-H",
            "Accept: application/dns-json",
        ]
        if resolve_pin:
            cmd.extend(["--resolve", resolve_pin])
        cmd.append(query_url)

        try:
            proc, bind_mode, bind_warn = _run_curl_with_iface_fallback(
                cmd,
                timeout + 2,
                iface=iface,
                runner=runner,
                prefer_unbound=unbound,
            )
            if bind_mode == "unbound_fallback":
                unbound = True
                meta["curl_bind_mode"] = "unbound_fallback"
                if bind_warn and not meta["curl_bind_warning"]:
                    meta["curl_bind_warning"] = bind_warn
        except Exception as exc:  # noqa: BLE001
            last_error = f"{type(exc).__name__}: {exc}"
            continue

        if proc.returncode != 0:
            stderr_lines = (proc.stderr or "").strip().splitlines()
            detail = stderr_lines[-1] if stderr_lines else f"curl exit {proc.returncode}"
            last_error = detail
            continue
        if not proc.stdout:
            last_error = "empty DoH response"
            continue
        ip = parse_doh_answer(proc.stdout)
        if ip:
            return ip, meta
        last_error = "no usable non-fake-ip A record in DoH response"

    meta["error"] = last_error or "all DoH endpoints failed"
    return None, meta


def resolve_doh(
    host: str,
    iface: str,
    *,
    timeout: float = 6.0,
    endpoints: tuple[tuple[str, str | None], ...] = DOH_ENDPOINTS,
    runner: Callable[[list[str], float], subprocess.CompletedProcess[str]] | None = None,
) -> str | None:
    """Resolve an A record via pure-IP HTTPS DoH bound to a physical interface (with unbound fallback)."""
    ip, _meta = resolve_doh_with_meta(
        host,
        iface,
        timeout=timeout,
        endpoints=endpoints,
        runner=runner,
    )
    return ip


def parse_headers(raw_headers: str) -> dict[str, str]:
    """Parse curl `-D` response headers, keeping the final response block."""
    blocks = [b for b in re.split(r"\r?\n\r?\n", raw_headers.strip()) if b.strip()]
    target = blocks[-1] if blocks else ""
    headers: dict[str, str] = {}
    for line in target.splitlines():
        if ":" not in line:
            continue
        k, v = line.split(":", 1)
        headers[k.strip().lower()] = v.strip()
    return headers


def parse_subscription_userinfo(header_value: str | None) -> dict[str, Any]:
    """Parse Clash `subscription-userinfo` response header into normalized metrics."""
    if not header_value:
        return {}
    out: dict[str, Any] = {}
    for part in header_value.split(";"):
        part = part.strip()
        if "=" not in part:
            continue
        k, v = part.split("=", 1)
        k = k.strip().lower()
        v = v.strip()
        if k in ("upload", "download", "total", "expire"):
            try:
                out[k] = int(float(v))
            except ValueError:
                continue
    if "total" in out:
        used = out.get("upload", 0) + out.get("download", 0)
        remaining = out["total"] - used
        out["used"] = used
        out["remaining"] = remaining
        out["remaining_gb"] = round(remaining / (1024**3), 2)
        out["total_gb"] = round(out["total"] / (1024**3), 2)
        out["used_gb"] = round(used / (1024**3), 2)
    if out.get("expire"):
        try:
            out["expire_date"] = dt.datetime.fromtimestamp(
                out["expire"], tz=dt.timezone.utc
            ).strftime("%Y-%m-%d %H:%M UTC")
        except (OverflowError, OSError, ValueError):
            pass
    return out


def fetch_subscription(
    url: str,
    user_agent: str,
    iface: str,
    *,
    timeout: float = 20.0,
    max_redirects: int = 5,
    doh_resolver: Callable[[str, str], str | None] | None = None,
    runner: Callable[[list[str], float], subprocess.CompletedProcess[str]] | None = None,
) -> dict[str, Any]:
    """Fetch subscription YAML directly over a physical NIC, bypassing TUN & proxies."""
    current_url = (url or "").strip()
    if not current_url or not current_url.startswith(("http://", "https://")):
        return {
            "ok": False,
            "http_code": 0,
            "error": "Invalid subscription URL (must start with http:// or https://)",
            "iface": iface,
        }

    ua = (user_agent or DEFAULT_USER_AGENT).strip() or DEFAULT_USER_AGENT
    last_ip: str | None = None
    curl_bind_mode = "interface_bound"
    curl_bind_warning: str | None = None

    for _hop in range(max_redirects + 1):
        parsed = urllib.parse.urlparse(current_url)
        host = parsed.hostname or ""
        if not host:
            return {"ok": False, "http_code": 0, "error": "Subscription URL missing hostname", "iface": iface}
        port = parsed.port or (443 if parsed.scheme == "https" else 80)

        doh_error: str | None = None
        if doh_resolver is not None:
            resolved_ip = doh_resolver(host, iface)
        else:
            resolved_ip, doh_meta = resolve_doh_with_meta(
                host,
                iface,
                runner=runner,
                prefer_unbound=(curl_bind_mode == "unbound_fallback"),
            )
            doh_error = doh_meta.get("error")
            if doh_meta.get("curl_bind_mode") == "unbound_fallback":
                curl_bind_mode = "unbound_fallback"
                if doh_meta.get("curl_bind_warning") and not curl_bind_warning:
                    curl_bind_warning = doh_meta["curl_bind_warning"]

        if not resolved_ip:
            err_msg = f"DoH resolution failed for {host}"
            if doh_error:
                err_msg = f"{err_msg} ({doh_error})"
            res_fail: dict[str, Any] = {
                "ok": False,
                "http_code": 0,
                "error": err_msg,
                "iface": iface,
                "curl_bind_mode": curl_bind_mode,
            }
            if curl_bind_warning:
                res_fail["curl_bind_warning"] = curl_bind_warning
            return res_fail
        last_ip = resolved_ip

        hdr_fd, hdr_tmp = tempfile.mkstemp(prefix="ep-sub-hdr-", suffix=".txt")
        body_fd, body_tmp = tempfile.mkstemp(prefix="ep-sub-body-", suffix=".yaml")
        os.close(hdr_fd)
        os.close(body_fd)
        try:
            cmd = [
                "curl",
                "-sS",
                "--noproxy",
                "*",
                "--interface",
                iface,
                "--resolve",
                f"{host}:{port}:{resolved_ip}",
                "-A",
                ua,
                "-D",
                hdr_tmp,
                "-o",
                body_tmp,
                "-w",
                "%{http_code}",
                "--max-time",
                str(max(5, int(round(timeout)))),
                current_url,
            ]
            try:
                proc, hop_bind_mode, hop_bind_warn = _run_curl_with_iface_fallback(
                    cmd,
                    timeout + 5,
                    iface=iface,
                    runner=runner,
                    prefer_unbound=(curl_bind_mode == "unbound_fallback"),
                )
                if hop_bind_mode == "unbound_fallback":
                    curl_bind_mode = "unbound_fallback"
                    if hop_bind_warn and not curl_bind_warning:
                        curl_bind_warning = hop_bind_warn
            except subprocess.TimeoutExpired:
                return {
                    "ok": False,
                    "http_code": 0,
                    "resolved_ip": last_ip,
                    "error": f"Fetch timed out (>{int(timeout)}s)",
                    "iface": iface,
                    "curl_bind_mode": curl_bind_mode,
                    **({"curl_bind_warning": curl_bind_warning} if curl_bind_warning else {}),
                }
            except Exception as exc:  # noqa: BLE001
                return {
                    "ok": False,
                    "http_code": 0,
                    "resolved_ip": last_ip,
                    "error": f"curl execution error: {type(exc).__name__}",
                    "iface": iface,
                    "curl_bind_mode": curl_bind_mode,
                    **({"curl_bind_warning": curl_bind_warning} if curl_bind_warning else {}),
                }

            raw_headers = Path_read_text(hdr_tmp)
            headers = parse_headers(raw_headers)
            http_code_str = (proc.stdout or "").strip()
            http_code = int(http_code_str) if http_code_str.isdigit() else 0

            if proc.returncode != 0:
                stderr_msg = (proc.stderr or "").strip().splitlines()
                detail = stderr_msg[-1] if stderr_msg else f"curl exit {proc.returncode}"
                return {
                    "ok": False,
                    "http_code": http_code,
                    "resolved_ip": last_ip,
                    "error": f"Fetch failed: {detail}",
                    "iface": iface,
                    "curl_bind_mode": curl_bind_mode,
                    **({"curl_bind_warning": curl_bind_warning} if curl_bind_warning else {}),
                }

            if http_code in (301, 302, 303, 307, 308):
                location = headers.get("location")
                if not location:
                    return {
                        "ok": False,
                        "http_code": http_code,
                        "resolved_ip": last_ip,
                        "error": f"HTTP {http_code} redirect missing Location header",
                        "iface": iface,
                        "curl_bind_mode": curl_bind_mode,
                        **({"curl_bind_warning": curl_bind_warning} if curl_bind_warning else {}),
                    }
                current_url = urllib.parse.urljoin(current_url, location)
                continue

            body_text = Path_read_text(body_tmp)
            if http_code != 200:
                return {
                    "ok": False,
                    "http_code": http_code,
                    "resolved_ip": last_ip,
                    "headers": headers,
                    "error": f"Unexpected HTTP status {http_code}",
                    "iface": iface,
                    "curl_bind_mode": curl_bind_mode,
                    **({"curl_bind_warning": curl_bind_warning} if curl_bind_warning else {}),
                }

            userinfo = parse_subscription_userinfo(headers.get("subscription-userinfo"))
            out: dict[str, Any] = {
                "ok": True,
                "http_code": http_code,
                "resolved_ip": last_ip,
                "headers": headers,
                "userinfo": userinfo,
                "body": body_text,
                "final_url": current_url,
                "iface": iface,
                "curl_bind_mode": curl_bind_mode,
            }
            if curl_bind_warning:
                out["curl_bind_warning"] = curl_bind_warning
            return out
        finally:
            for tmp in (hdr_tmp, body_tmp):
                try:
                    os.unlink(tmp)
                except OSError:
                    pass

    return {
        "ok": False,
        "http_code": 0,
        "resolved_ip": last_ip,
        "error": f"Exceeded max redirects ({max_redirects})",
        "iface": iface,
    }


def Path_read_text(path_str: str) -> str:
    try:
        with open(path_str, encoding="utf-8", errors="replace") as fh:
            return fh.read()
    except OSError:
        return ""


# --------------------------------------------------------------------------- Sampled TCP RTT probing

def sample_probe_nodes(real_proxies: list[dict[str, Any]], max_samples: int = 6) -> list[dict[str, Any]]:
    """Select up to `max_samples` unique (server, port) endpoints, prioritizing core regions."""
    unique: dict[tuple[str, int], dict[str, Any]] = {}
    for proxy in real_proxies:
        server = str(proxy.get("server", "")).strip()
        port_raw = proxy.get("port")
        try:
            port = int(port_raw)
        except (TypeError, ValueError):
            continue
        if not server or not (1 <= port <= 65535):
            continue
        key = (server, port)
        name = str(proxy.get("name", "")).lower()
        prio = (
            0
            if any(kw in name for kw in PRIORITY_KEYWORDS[:5])
            else (1 if any(kw in name for kw in PRIORITY_KEYWORDS[5:]) else 2)
        )
        existing = unique.get(key)
        if existing is None or prio < existing["_prio"]:
            unique[key] = {
                "name": str(proxy.get("name", "")),
                "server": server,
                "port": port,
                "_prio": prio,
            }

    ordered = sorted(unique.values(), key=lambda x: (x["_prio"], x["server"], x["port"]))
    selected: list[dict[str, Any]] = []
    seen_servers: set[str] = set()
    for item in ordered:
        if len(selected) >= max_samples:
            break
        if item["server"] not in seen_servers:
            selected.append({"name": item["name"], "server": item["server"], "port": item["port"]})
            seen_servers.add(item["server"])
    if len(selected) < max_samples:
        picked = {(s["server"], s["port"]) for s in selected}
        for item in ordered:
            if len(selected) >= max_samples:
                break
            if (item["server"], item["port"]) not in picked:
                selected.append({"name": item["name"], "server": item["server"], "port": item["port"]})
                picked.add((item["server"], item["port"]))
    return selected


def _bind_socket_to_interface(
    sock: socket.socket,
    iface: str,
    platform_name: str,
) -> tuple[str, str | None]:
    """Bind a socket to a physical interface; degrade gracefully when unprivileged/unsupported."""
    plat = platform_name.lower()
    if not iface:
        return "unbound", None

    if plat == "darwin":
        if hasattr(socket, "if_nametoindex"):
            try:
                ifindex = socket.if_nametoindex(iface)
                sock.setsockopt(socket.IPPROTO_IP, IP_BOUND_IF, struct.pack("I", ifindex))
                return "ip_bound_if", None
            except OSError as exc:
                return "unbound_fallback", f"IP_BOUND_IF failed ({type(exc).__name__}: {exc})"
        return "unbound_fallback", "if_nametoindex unavailable"

    if plat.startswith("linux"):
        try:
            sock.setsockopt(socket.SOL_SOCKET, SO_BINDTODEVICE, iface.encode("ascii") + b"\x00")
            return "so_bindtodevice", None
        except OSError as exc:
            # Non-root Linux containers/CI commonly return EPERM for SO_BINDTODEVICE.
            return "unbound_fallback", f"SO_BINDTODEVICE failed ({type(exc).__name__}: {exc})"

    return "unbound_fallback", f"interface binding not supported on {plat}"


def tcp_probe_bound(
    ip: str,
    port: int,
    iface: str,
    timeout: float = 4.0,
    *,
    platform_name: str | None = None,
    socket_factory: Callable[[], socket.socket] | None = None,
) -> dict[str, Any]:
    """Measure TCP handshake RTT bound to a physical NIC, gracefully degrading when unprivileged."""
    plat = platform_name or sys.platform
    sock = socket_factory() if socket_factory is not None else socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    bind_mode = "unbound"
    bind_warning: str | None = None
    try:
        bind_mode, bind_warning = _bind_socket_to_interface(sock, iface, plat)
        sock.settimeout(timeout)
        t0 = time.perf_counter()
        sock.connect((ip, port))
        rtt_ms = round((time.perf_counter() - t0) * 1000.0, 1)
        result: dict[str, Any] = {
            "ok": True,
            "rtt_ms": rtt_ms,
            "error": None,
            "bind_mode": bind_mode,
        }
        if bind_warning:
            result["bind_warning"] = bind_warning
        return result
    except OSError as exc:
        result = {
            "ok": False,
            "rtt_ms": None,
            "error": f"{type(exc).__name__}: {exc}",
            "bind_mode": bind_mode,
        }
        if bind_warning:
            result["bind_warning"] = bind_warning
        return result
    finally:
        try:
            sock.close()
        except OSError:
            pass


def probe_sampled_nodes(
    real_proxies: list[dict[str, Any]],
    iface: str,
    *,
    max_samples: int = 6,
    timeout: float = 4.0,
    doh_resolver: Callable[[str, str], str | None] | None = None,
    tcp_prober: Callable[[str, int, str, float], dict[str, Any] | tuple[bool, float | None, str | None]] | None = None,
) -> dict[str, Any]:
    """Resolve and TCP-probe a deduplicated sample of real subscription nodes."""
    resolver = doh_resolver or resolve_doh
    prober = tcp_prober or tcp_probe_bound
    samples = sample_probe_nodes(real_proxies, max_samples=max_samples)
    dns_cache: dict[str, str | None] = {}
    results: list[dict[str, Any]] = []
    reachable = 0
    bind_modes: set[str] = set()

    for item in samples:
        server = item["server"]
        if server not in dns_cache:
            dns_cache[server] = resolver(server, iface)
        ip = dns_cache[server]
        if not ip:
            results.append(
                {
                    "name": item["name"],
                    "server": server,
                    "port": item["port"],
                    "ip": None,
                    "ok": False,
                    "rtt_ms": None,
                    "bind_mode": "dns_failed",
                    "error": "DoH resolution failed",
                }
            )
            continue

        raw = prober(ip, item["port"], iface, timeout)
        if isinstance(raw, dict):
            ok = bool(raw.get("ok"))
            rtt_ms = raw.get("rtt_ms")
            err = raw.get("error")
            bind_mode = str(raw.get("bind_mode") or "unknown")
            bind_warning = raw.get("bind_warning")
        else:
            ok, rtt_ms, err = raw
            bind_mode = "custom"
            bind_warning = None

        bind_modes.add(bind_mode)
        if ok:
            reachable += 1
        entry: dict[str, Any] = {
            "name": item["name"],
            "server": server,
            "port": item["port"],
            "ip": ip,
            "ok": ok,
            "rtt_ms": rtt_ms,
            "bind_mode": bind_mode,
            "error": err,
        }
        if bind_warning:
            entry["bind_warning"] = bind_warning
        results.append(entry)

    return {
        "total": len(results),
        "reachable": reachable,
        "bind_mode": sorted(bind_modes)[0] if len(bind_modes) == 1 else (",".join(sorted(bind_modes)) or "none"),
        "samples": results,
    }
