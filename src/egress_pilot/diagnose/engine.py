"""Strictly read-only full-chain network triage engine for Clash/Mihomo/Stash setups."""
from __future__ import annotations

import ipaddress
import json
import os
import re
import subprocess
import urllib.error
import urllib.parse
import urllib.request
from datetime import datetime
from pathlib import Path
from typing import Any

import yaml

from .doctor import run_doctor

DEFAULT_CONTROLLER = "http://127.0.0.1:9090"
DEFAULT_PROXY = "http://127.0.0.1:7897"
DEFAULT_TIMEOUT = 8.0
DEFAULT_MAX_CHAIN_DEPTH = 32

NOISE_LOG_SUBSTRINGS: tuple[str, ...] = (
    "unmapped fake IP: 198.18.255.255",
)

DEFAULT_KEY_GROUPS: tuple[str, ...] = (
    "Proxy",
    "Auto",
    "Fallback",
    "AI",
    "Static-Chain",
    "GitHub",
    "JP-Auto",
    "SG-Auto",
    "US-Auto",
    "🔰 节点选择",
    "♻️ 自动选择",
    "⚙️ 故障转移",
    "🐟 漏网之鱼",
    "🇯🇵 日本自动",
    "🇸🇬 新加坡自动",
    "🇺🇸 美国自动",
)

IMPORTANT_RESPONSE_HEADERS: tuple[str, ...] = (
    "server",
    "cf-ray",
    "cf-mitigated",
    "x-cache",
    "via",
    "content-type",
    "retry-after",
)

CURL_META_PREFIX = "__CURL_META__"
_VERSION_RE = re.compile(r"^#\s*(?:stash|egress)-config-version\s*:\s*(.+?)\s*$", re.IGNORECASE)
_LOG_ERROR_RE = re.compile(
    r"\[(?:WARN|ERROR)\]|failed|timed?\s*out|error=|connection\s+reset|refused|eof|closed",
    re.IGNORECASE,
)
_PROXY_ENV_KEYS = (
    "http_proxy",
    "https_proxy",
    "all_proxy",
    "HTTP_PROXY",
    "HTTPS_PROXY",
    "ALL_PROXY",
)
_CONTEXT_RULE_TYPES = {
    "PROCESS-NAME",
    "PROCESS-PATH",
    "NETWORK",
    "DST-PORT",
    "SRC-PORT",
    "SRC-IP-CIDR",
    "IN-TYPE",
    "UID",
}
_DYNAMIC_RULE_TYPES = {"GEOIP", "GEOSITE", "RULE-SET"}
_BUILTIN_TARGETS = {"DIRECT", "REJECT", "REJECT-DROP", "PASS"}
_FAKE_IP_NET = ipaddress.ip_network("198.18.0.0/15")


def resolve_secret(
    cli_secret: str | None = None,
    core_config_data: dict[str, Any] | None = None,
) -> tuple[str, str]:
    """Resolve Controller Bearer secret without ever exposing its value in reports."""
    if cli_secret:
        return cli_secret, "cli"
    for env_key in ("EGRESS_CONTROLLER_SECRET", "STASH_API_SECRET", "CLASH_API_SECRET"):
        val = os.environ.get(env_key, "").strip()
        if val:
            return val, f"env:{env_key}"
    if isinstance(core_config_data, dict):
        cfg_secret = core_config_data.get("secret")
        if isinstance(cfg_secret, str) and cfg_secret.strip():
            return cfg_secret.strip(), "config"
    return "", "none"


def _format_age(mtime_epoch: float, now_epoch: float | None = None) -> str:
    now = now_epoch if now_epoch is not None else datetime.now().timestamp()
    delta = max(0, int(now - mtime_epoch))
    if delta < 60:
        return f"{delta}s ago"
    if delta < 3600:
        return f"{delta // 60}m ago"
    if delta < 86400:
        hours, rem = divmod(delta, 3600)
        return f"{hours}h {rem // 60}m ago"
    days, rem = divmod(delta, 86400)
    return f"{days}d {rem // 3600}h ago"


def inspect_core_config(config_path: Path | None) -> tuple[dict[str, Any], dict[str, Any] | None]:
    """Read-only inspection of a Clash/Mihomo/Stash config YAML."""
    info: dict[str, Any] = {
        "path": str(config_path) if config_path is not None else None,
        "exists": False,
        "mtime": None,
        "mtime_epoch": None,
        "age": None,
        "version": None,
        "mode": None,
        "mixed_port": None,
        "rules_count": 0,
        "groups_count": 0,
        "error": None,
    }
    if config_path is None or not config_path.is_file():
        return info, None

    info["exists"] = True
    try:
        st = config_path.stat()
        info["mtime_epoch"] = st.st_mtime
        info["mtime"] = datetime.fromtimestamp(st.st_mtime).astimezone().isoformat(timespec="seconds")
        info["age"] = _format_age(st.st_mtime)
        raw_text = config_path.read_text(encoding="utf-8", errors="replace")
    except OSError as exc:
        info["error"] = f"failed to read config: {exc}"
        return info, None

    for line in raw_text.splitlines()[:20]:
        m = _VERSION_RE.match(line.strip())
        if m:
            info["version"] = m.group(1)
            break

    try:
        parsed = yaml.safe_load(raw_text)
    except yaml.YAMLError as exc:
        info["error"] = f"YAML parse error: {exc}"
        return info, None

    if not isinstance(parsed, dict):
        info["error"] = "config root is not a YAML mapping"
        return info, None

    info["mode"] = parsed.get("mode")
    info["mixed_port"] = parsed.get("mixed-port")
    info["rules_count"] = len(parsed.get("rules") or [])
    info["groups_count"] = len(parsed.get("proxy-groups") or [])
    return info, parsed


def controller_get_json(
    controller: str,
    endpoint: str,
    *,
    secret: str = "",
    timeout: float = DEFAULT_TIMEOUT,
) -> tuple[dict[str, Any] | None, str | None]:
    """Read-only GET against local Controller API, strictly bypassing environment proxies."""
    base = controller.rstrip("/")
    if not base.startswith(("http://", "https://")):
        base = "http://" + base
    url = f"{base}/{endpoint.lstrip('/')}"
    headers = {"Accept": "application/json"}
    if secret:
        headers["Authorization"] = f"Bearer {secret}"
    req = urllib.request.Request(url, headers=headers, method="GET")
    opener = urllib.request.build_opener(urllib.request.ProxyHandler({}))
    try:
        with opener.open(req, timeout=timeout) as resp:
            raw = resp.read().decode("utf-8", errors="replace")
        data = json.loads(raw)
        if not isinstance(data, dict):
            return None, f"controller returned non-object JSON ({url})"
        return data, None
    except urllib.error.HTTPError as exc:
        body = ""
        try:
            body = exc.read().decode("utf-8", errors="replace").strip()
        except Exception:
            pass
        detail = f": {body}" if body else ""
        return None, f"HTTP {exc.code} {exc.reason}{detail}"
    except (urllib.error.URLError, TimeoutError, OSError, json.JSONDecodeError) as exc:
        return None, str(exc)


def resolve_proxy_chain(
    proxies_map: dict[str, Any],
    start: str,
    *,
    max_depth: int = DEFAULT_MAX_CHAIN_DEPTH,
) -> list[str]:
    """Recursively expand Policy Group -> ... -> Final Node with cycle and depth protection."""
    if not start or max_depth <= 0:
        return []
    chain: list[str] = [start]
    visited: set[str] = {start}
    current = start
    while len(chain) < max_depth and current in proxies_map and isinstance(proxies_map[current], dict):
        nxt = proxies_map[current].get("now")
        if not isinstance(nxt, str) or not nxt or nxt in visited:
            break
        chain.append(nxt)
        visited.add(nxt)
        current = nxt
    return chain


def extract_key_groups(
    proxies_map: dict[str, Any],
    *,
    key_groups: tuple[str, ...] = DEFAULT_KEY_GROUPS,
) -> list[dict[str, Any]]:
    """Extract current landing nodes for key policy groups and auto-test groups."""
    ordered_names: list[str] = [name for name in key_groups if name in proxies_map]
    for name, info in proxies_map.items():
        if name in ordered_names or not isinstance(info, dict):
            continue
        ptype = str(info.get("type") or "").lower()
        if ptype in {"urltest", "url-test"} and (name.endswith("-Auto") or name.endswith("自动")):
            ordered_names.append(name)

    if not ordered_names:
        for name, info in proxies_map.items():
            if not isinstance(info, dict):
                continue
            ptype = str(info.get("type") or "").lower()
            if ptype in {"selector", "select", "urltest", "url-test", "fallback"} and name != "GLOBAL":
                ordered_names.append(name)

    results: list[dict[str, Any]] = []
    for name in ordered_names:
        info = proxies_map.get(name) or {}
        now = info.get("now")
        chain = resolve_proxy_chain(proxies_map, name)
        resolved = chain[-1] if len(chain) > 1 else (now or name)
        results.append({
            "name": name,
            "type": info.get("type"),
            "now": now,
            "chain": chain,
            "resolved": resolved,
        })
    return results


def parse_target(raw_target: str) -> dict[str, Any]:
    """Parse a domain or URL into normalized probe_url, host, port, and is_ip."""
    raw = raw_target.strip()
    if not raw:
        raise ValueError("target must not be empty")
    probe_url = raw if "://" in raw else f"https://{raw}"
    parsed = urllib.parse.urlsplit(probe_url)
    host = (parsed.hostname or "").strip().rstrip(".").lower()
    if not host:
        raise ValueError(f"cannot extract host from target: {raw_target}")
    is_ip = False
    try:
        ipaddress.ip_address(host)
        is_ip = True
    except ValueError:
        pass
    port = parsed.port
    if port is None:
        port = 443 if parsed.scheme == "https" else 80
    return {
        "raw": raw,
        "url": probe_url,
        "scheme": parsed.scheme,
        "host": host,
        "port": port,
        "is_ip": is_ip,
    }


def _split_top_level(text: str, sep: str = ",") -> list[str]:
    parts: list[str] = []
    buf: list[str] = []
    depth = 0
    for ch in text:
        if ch == "(":
            depth += 1
            buf.append(ch)
        elif ch == ")":
            depth = max(0, depth - 1)
            buf.append(ch)
        elif ch == sep and depth == 0:
            parts.append("".join(buf).strip())
            buf = []
        else:
            buf.append(ch)
    parts.append("".join(buf).strip())
    return parts


def _strip_outer_parens(expr: str) -> str:
    s = expr.strip()
    while s.startswith("(") and s.endswith(")"):
        depth = 0
        wraps_all = True
        for i, ch in enumerate(s):
            if ch == "(":
                depth += 1
            elif ch == ")":
                depth -= 1
                if depth == 0 and i != len(s) - 1:
                    wraps_all = False
                    break
        if wraps_all and depth == 0:
            s = s[1:-1].strip()
        else:
            break
    return s


def _eval_atomic_rule(rule_type: str, payload: str, host: str, ip_obj: Any) -> bool | None:
    rt = rule_type.upper()
    pl = payload.strip()
    if rt == "DOMAIN":
        return host == pl.lower().rstrip(".")
    if rt == "DOMAIN-SUFFIX":
        suffix = pl.lower().lstrip(".").rstrip(".")
        return bool(suffix) and (host == suffix or host.endswith("." + suffix))
    if rt == "DOMAIN-KEYWORD":
        return bool(pl) and (pl.lower() in host)
    if rt == "DOMAIN-REGEX":
        try:
            return bool(re.search(pl, host, re.IGNORECASE))
        except re.error:
            return False
    if rt in ("IP-CIDR", "IP-CIDR6"):
        if ip_obj is None:
            return False
        try:
            net = ipaddress.ip_network(pl, strict=False)
        except ValueError:
            return False
        return ip_obj.version == net.version and ip_obj in net
    if rt in _CONTEXT_RULE_TYPES or rt in _DYNAMIC_RULE_TYPES:
        return None
    return None


def _eval_compound_expr(op: str, payload: str, host: str, ip_obj: Any) -> tuple[bool | None, bool, list[str]]:
    inner = _strip_outer_parens(payload)
    sub_tokens = _split_top_level(inner)
    results: list[bool | None] = []
    domain_hit = False
    context_types: list[str] = []

    for tok in sub_tokens:
        clause = _strip_outer_parens(tok)
        cparts = _split_top_level(clause)
        if len(cparts) < 2:
            results.append(None)
            continue
        ctype = cparts[0].upper()
        cpayload = cparts[1]
        if ctype in ("AND", "OR", "NOT"):
            sub_res, sub_hit, sub_ctx = _eval_compound_expr(ctype, cpayload, host, ip_obj)
            results.append(sub_res)
            domain_hit = domain_hit or sub_hit
            for ct in sub_ctx:
                if ct not in context_types:
                    context_types.append(ct)
        else:
            ev = _eval_atomic_rule(ctype, cpayload, host, ip_obj)
            results.append(ev)
            if ev is True and ctype in ("DOMAIN", "DOMAIN-SUFFIX", "DOMAIN-KEYWORD", "DOMAIN-REGEX", "IP-CIDR", "IP-CIDR6"):
                domain_hit = True
            if ev is None and (ctype in _CONTEXT_RULE_TYPES or ctype in _DYNAMIC_RULE_TYPES):
                if ctype not in context_types:
                    context_types.append(ctype)

    op_u = op.upper()
    if op_u == "AND":
        if any(r is False for r in results):
            return False, domain_hit, context_types
        if results and all(r is True for r in results):
            return True, domain_hit, context_types
        return None, domain_hit, context_types
    if op_u == "OR":
        if any(r is True for r in results):
            return True, domain_hit, context_types
        if results and all(r is False for r in results):
            return False, domain_hit, context_types
        return None, domain_hit, context_types
    if op_u == "NOT":
        if len(results) == 1 and results[0] is not None:
            return (not results[0]), domain_hit, context_types
        return None, domain_hit, context_types
    return None, domain_hit, context_types


def normalize_controller_rules(api_payload: dict[str, Any]) -> list[str]:
    """Convert Controller /rules JSON payload into standard Clash rule strings."""
    out: list[str] = []
    for item in (api_payload.get("rules") or []):
        if not isinstance(item, dict):
            continue
        rtype = str(item.get("type") or "").strip()
        payload = str(item.get("payload") or "").strip()
        proxy = str(item.get("proxy") or "").strip()
        if not rtype or not proxy:
            continue
        if rtype.upper() in ("MATCH", "FINAL") or not payload:
            out.append(f"{rtype},{proxy}")
        else:
            out.append(f"{rtype},{payload},{proxy}")
    return out


def match_rules(
    rules: list[str],
    host: str,
    proxies_map: dict[str, Any] | None = None,
) -> dict[str, Any]:
    """Simulate top-down rule evaluation and expand the matched policy chain."""
    host_l = host.strip().rstrip(".").lower()
    ip_obj = None
    try:
        ip_obj = ipaddress.ip_address(host_l)
    except ValueError:
        pass

    conditional_matches: list[dict[str, Any]] = []
    dynamic_rules_passed: list[dict[str, Any]] = []
    process_rules_skipped = 0
    matched: dict[str, Any] | None = None

    for idx, raw in enumerate(rules, start=1):
        rule_str = str(raw).strip()
        if not rule_str or rule_str.startswith("#"):
            continue
        parts = _split_top_level(rule_str)
        if not parts:
            continue
        rtype = parts[0].upper()

        if rtype in ("MATCH", "FINAL"):
            target = parts[1] if len(parts) >= 2 else ""
            matched = {
                "index": idx,
                "rule": rule_str,
                "type": rtype,
                "payload": "",
                "target": target,
            }
            break

        if len(parts) < 3:
            continue

        payload = parts[1]
        target = parts[2]

        if rtype in ("PROCESS-NAME", "PROCESS-PATH"):
            process_rules_skipped += 1
            continue

        if rtype in _DYNAMIC_RULE_TYPES:
            dynamic_rules_passed.append({
                "index": idx,
                "rule": rule_str,
                "type": rtype,
                "payload": payload,
                "target": target,
                "note": "depends on runtime IP/GeoIP or external rule-set",
            })
            continue

        if rtype in ("AND", "OR", "NOT"):
            res, domain_hit, ctx_types = _eval_compound_expr(rtype, payload, host_l, ip_obj)
            if res is True:
                matched = {
                    "index": idx,
                    "rule": rule_str,
                    "type": rtype,
                    "payload": payload,
                    "target": target,
                }
                break
            if res is None and domain_hit:
                ctx_desc = "/".join(ctx_types) if ctx_types else "runtime context"
                conditional_matches.append({
                    "index": idx,
                    "rule": rule_str,
                    "type": rtype,
                    "target": target,
                    "note": f"matched domain clause, depends on {ctx_desc}",
                })
            continue

        ev = _eval_atomic_rule(rtype, payload, host_l, ip_obj)
        if ev is True:
            matched = {
                "index": idx,
                "rule": rule_str,
                "type": rtype,
                "payload": payload,
                "target": target,
            }
            break

    chain: list[str] = []
    resolved_node: str | None = None
    if matched and matched.get("target"):
        tgt = matched["target"]
        if proxies_map and tgt not in _BUILTIN_TARGETS:
            chain = resolve_proxy_chain(proxies_map, tgt)
            resolved_node = chain[-1] if chain else tgt
        else:
            chain = [tgt]
            resolved_node = tgt

    return {
        "host": host_l,
        "matched": matched,
        "chain": chain,
        "resolved_node": resolved_node,
        "conditional_matches": conditional_matches,
        "dynamic_rules_passed": dynamic_rules_passed,
        "process_rules_skipped": process_rules_skipped,
    }


def build_curl_command(
    url: str,
    *,
    proxy: str | None = None,
    timeout: float = DEFAULT_TIMEOUT,
) -> list[str]:
    """Build a read-only curl HEAD probe command (via proxy or explicit --noproxy '*')."""
    connect_timeout = min(float(timeout), 5.0)
    cmd = [
        "curl",
        "-sS",
        "-I",
        "-L",
        "--max-redirs",
        "5",
        "--connect-timeout",
        f"{connect_timeout:g}",
        "--max-time",
        f"{float(timeout):g}",
    ]
    if proxy:
        cmd.extend(["--proxy", proxy])
    else:
        cmd.extend(["--noproxy", "*"])
    meta_fmt = (
        f"\n{CURL_META_PREFIX}"
        "%{http_code}\t%{time_total}\t%{time_connect}\t%{time_starttransfer}"
        "\t%{remote_ip}\t%{url_effective}\t%{num_redirects}"
    )
    cmd.extend(["-w", meta_fmt, url])
    return cmd


def parse_curl_output(stdout: str, stderr: str, returncode: int) -> dict[str, Any]:
    """Parse curl -sS -I -L -w output for status, redirects, latency, and key headers."""
    meta: dict[str, Any] = {}
    header_section = stdout
    marker = CURL_META_PREFIX
    if marker in stdout:
        before, after = stdout.rsplit(marker, 1)
        header_section = before
        fields = after.strip().split("\t")
        if len(fields) >= 7:
            try:
                meta["http_code"] = int(fields[0])
            except ValueError:
                meta["http_code"] = None
            for key, raw_val in (
                ("time_total_s", fields[1]),
                ("time_connect_s", fields[2]),
                ("time_ttfb_s", fields[3]),
            ):
                try:
                    meta[key] = round(float(raw_val), 3)
                except ValueError:
                    meta[key] = None
            meta["remote_ip"] = fields[4] or None
            meta["url_effective"] = fields[5] or None
            try:
                meta["num_redirects"] = int(fields[6])
            except ValueError:
                meta["num_redirects"] = 0

    raw_blocks = re.split(r"\r?\n\r?\n+", header_section.strip()) if header_section.strip() else []
    hops: list[dict[str, Any]] = []
    last_headers: dict[str, str] = {}

    for block in raw_blocks:
        lines = [ln.rstrip("\r") for ln in block.splitlines() if ln.strip()]
        if not lines:
            continue
        status_line = lines[0]
        if not status_line.upper().startswith("HTTP/"):
            continue
        if re.match(r"^HTTP/\S+\s+200\s+(?:Connection|Tunnel)\s+established\b", status_line, re.IGNORECASE):
            continue
        m_status = re.match(r"^HTTP/\S+\s+(\d{3})\b", status_line)
        status_code = int(m_status.group(1)) if m_status else None
        blk_headers: dict[str, str] = {}
        for ln in lines[1:]:
            if ":" not in ln:
                continue
            hk, hv = ln.split(":", 1)
            blk_headers[hk.strip().lower()] = hv.strip()
        hops.append({
            "status": status_code,
            "status_line": status_line,
            "location": blk_headers.get("location"),
        })
        last_headers = blk_headers

    selected_headers = {
        k: last_headers[k]
        for k in IMPORTANT_RESPONSE_HEADERS
        if k in last_headers
    }
    final_status = meta.get("http_code")
    if not final_status and hops:
        final_status = hops[-1]["status"]

    redirect_chain = [
        {"status": h["status"], "location": h["location"]}
        for h in hops
        if h.get("location")
    ]
    error_text = stderr.strip() or None
    return {
        "ok": returncode == 0 and bool(final_status),
        "returncode": returncode,
        "status_code": final_status or None,
        "hops": hops,
        "redirect_chain": redirect_chain,
        "time_total_s": meta.get("time_total_s"),
        "time_connect_s": meta.get("time_connect_s"),
        "time_ttfb_s": meta.get("time_ttfb_s"),
        "remote_ip": meta.get("remote_ip"),
        "url_effective": meta.get("url_effective"),
        "headers": selected_headers,
        "error": error_text,
    }


def run_curl_probe(
    url: str,
    *,
    proxy: str | None = None,
    timeout: float = DEFAULT_TIMEOUT,
) -> dict[str, Any]:
    """Run read-only curl probe, clearing proxy env vars when probing direct."""
    cmd = build_curl_command(url, proxy=proxy, timeout=timeout)
    env = dict(os.environ)
    if not proxy:
        for key in _PROXY_ENV_KEYS:
            env.pop(key, None)
    try:
        proc = subprocess.run(
            cmd,
            capture_output=True,
            text=True,
            timeout=float(timeout) + 3.0,
            env=env,
        )
        result = parse_curl_output(proc.stdout, proc.stderr, proc.returncode)
    except subprocess.TimeoutExpired:
        result = {
            "ok": False,
            "returncode": 124,
            "status_code": None,
            "hops": [],
            "redirect_chain": [],
            "time_total_s": round(float(timeout), 3),
            "time_connect_s": None,
            "time_ttfb_s": None,
            "remote_ip": None,
            "url_effective": None,
            "headers": {},
            "error": f"curl timed out after {timeout:g}s",
        }
    except OSError as exc:
        result = {
            "ok": False,
            "returncode": -1,
            "status_code": None,
            "hops": [],
            "redirect_chain": [],
            "time_total_s": None,
            "time_connect_s": None,
            "time_ttfb_s": None,
            "remote_ip": None,
            "url_effective": None,
            "headers": {},
            "error": str(exc),
        }
    result["mode"] = "proxy" if proxy else "direct"
    if proxy:
        result["proxy"] = proxy
    return result


def inspect_recent_logs(
    logs_dir: Path | None,
    *,
    host: str | None = None,
    node: str | None = None,
    max_bytes: int = 262144,
    max_host_lines: int = 8,
    max_node_lines: int = 5,
) -> dict[str, Any]:
    """Read tail of latest *.log file, filtering fake-ip noise and extracting host/node errors."""
    result: dict[str, Any] = {
        "logs_dir": str(logs_dir) if logs_dir is not None else None,
        "log_file": None,
        "mtime": None,
        "filtered_noise_count": 0,
        "host_matches": [],
        "node_matches": [],
        "error": None,
    }
    if logs_dir is None or not logs_dir.is_dir():
        result["error"] = "logs directory not found"
        return result

    log_files = [p for p in logs_dir.glob("*.log") if p.is_file()]
    if not log_files:
        result["error"] = "no *.log files found"
        return result

    latest = max(log_files, key=lambda p: p.stat().st_mtime)
    result["log_file"] = str(latest)
    try:
        st = latest.stat()
        result["mtime"] = datetime.fromtimestamp(st.st_mtime).astimezone().isoformat(timespec="seconds")
        with open(latest, "rb") as fh:
            if st.st_size > max_bytes:
                fh.seek(st.st_size - max_bytes)
                raw = fh.read()
                nl = raw.find(b"\n")
                if nl != -1:
                    raw = raw[nl + 1:]
            else:
                raw = fh.read()
        text = raw.decode("utf-8", errors="replace")
    except OSError as exc:
        result["error"] = f"failed to read log: {exc}"
        return result

    host_l = (host or "").strip().lower()
    node_s = (node or "").strip()
    if node_s in _BUILTIN_TARGETS:
        node_s = ""

    host_hits: list[str] = []
    node_hits: list[str] = []
    noise_count = 0

    for line in text.splitlines():
        s = line.strip()
        if not s:
            continue
        if any(noise in s for noise in NOISE_LOG_SUBSTRINGS):
            noise_count += 1
            continue
        if not _LOG_ERROR_RE.search(s):
            continue
        if host_l and host_l in s.lower():
            host_hits.append(s)
            continue
        if node_s and (f"node={node_s}" in s or node_s in s):
            node_hits.append(s)

    result["filtered_noise_count"] = noise_count
    result["host_matches"] = host_hits[-max_host_lines:]
    result["node_matches"] = node_hits[-max_node_lines:]
    return result


def _is_fake_ip(ip_str: str | None) -> bool:
    if not ip_str:
        return False
    try:
        ip = ipaddress.ip_address(ip_str.strip())
    except ValueError:
        return False
    return ip.version == 4 and ip in _FAKE_IP_NET


def generate_hints(report: dict[str, Any]) -> list[str]:
    """Generate structured triage recommendations from collected read-only evidence."""
    hints: list[str] = []

    ctrl = report.get("controller") or {}
    if ctrl.get("error"):
        err = str(ctrl["error"])
        if "401" in err:
            hints.append("Controller returned 401 Unauthorized; check --secret or EGRESS_CONTROLLER_SECRET.")
        else:
            hints.append(
                f"Cannot reach Controller ({ctrl.get('url')}): {err}; ensure your proxy client is running with external-controller enabled."
            )

    rule_match = report.get("rule_match")
    if rule_match:
        if rule_match.get("conditional_matches"):
            hints.append(
                f"{len(rule_match['conditional_matches'])} process/network-scoped compound rule(s) precede the static match; actual routing may vary by client process."
            )
        if rule_match.get("dynamic_rules_passed") and (rule_match.get("matched") or {}).get("type") in ("MATCH", "FINAL"):
            dyn_preview = ", ".join(d["rule"] for d in rule_match["dynamic_rules_passed"][:3])
            hints.append(f"Dynamic rule(s) ({dyn_preview}) precede fallback MATCH; runtime GeoIP/rule-set may intercept.")

    probes = report.get("probes") or {}
    proxy_p = probes.get("proxy")
    direct_p = probes.get("direct")
    if proxy_p and direct_p:
        p_code = proxy_p.get("status_code")
        d_code = direct_p.get("status_code")
        p_headers = proxy_p.get("headers") or {}
        p_blocked = p_code in (403, 429, 451) or bool(p_headers.get("cf-mitigated"))
        d_ok = bool(direct_p.get("ok")) and d_code is not None and 200 <= d_code < 400
        p_ok = bool(proxy_p.get("ok")) and p_code is not None and 200 <= p_code < 400

        if p_blocked and d_ok:
            hints.append(
                f"Proxy returned HTTP {p_code} (likely WAF/Cloudflare/egress-IP restriction) while direct returned HTTP {d_code}; switch to another region group, static chain, or direct."
            )
        elif p_blocked and not d_ok:
            hints.append(
                f"Proxy returned HTTP {p_code} (egress IP restricted/WAF) and direct also failed ({d_code or direct_p.get('error')}); try another region group or static residential chain."
            )
        elif not proxy_p.get("ok") and d_ok:
            hints.append(
                f"Proxy probe failed ({proxy_p.get('error') or 'no response'}) while direct succeeded (HTTP {d_code}); current egress node may be unhealthy."
            )
        elif p_ok and not direct_p.get("ok"):
            hints.append(
                f"Proxy succeeded (HTTP {p_code}) while direct was unreachable ({direct_p.get('error') or d_code}), consistent with proxy-required traffic."
            )
        elif not proxy_p.get("ok") and not direct_p.get("ok"):
            hints.append("Both proxy and direct probes failed; check target availability, local DNS, or upstream network.")

        if _is_fake_ip(direct_p.get("remote_ip")):
            hints.append(
                f"Direct probe resolved to fake-ip ({direct_p['remote_ip']}); local TUN DNS is intercepting this domain even with --noproxy '*'."
            )

    logs = report.get("logs") or {}
    host_log_cnt = len(logs.get("host_matches") or [])
    node_log_cnt = len(logs.get("node_matches") or [])
    if host_log_cnt > 0:
        hints.append(f"Found {host_log_cnt} recent log error(s) matching target host.")
    elif node_log_cnt > 0:
        hints.append(f"Found {node_log_cnt} recent log error(s) matching resolved egress node.")

    doctor = report.get("doctor") or {}
    for rec in doctor.get("recommendations") or []:
        if rec not in hints:
            hints.append(rec)

    return hints


def run_diagnosis(
    *,
    target: str | None = None,
    doctor: bool = False,
    secret: str | None = None,
    controller: str = DEFAULT_CONTROLLER,
    proxy: str = DEFAULT_PROXY,
    config_path: Path | None = None,
    logs_dir: Path | None = None,
    timeout: float = DEFAULT_TIMEOUT,
) -> dict[str, Any]:
    """Execute complete read-only diagnosis and return a structured, secret-free report dict."""
    core_info, core_data = inspect_core_config(config_path)
    resolved_secret, secret_source = resolve_secret(secret, core_data)

    proxies_payload, ctrl_err = controller_get_json(
        controller,
        "/proxies",
        secret=resolved_secret,
        timeout=timeout,
    )
    proxies_map = (proxies_payload or {}).get("proxies") if isinstance(proxies_payload, dict) else None
    if not isinstance(proxies_map, dict):
        proxies_map = {}

    groups_summary = extract_key_groups(proxies_map)

    report: dict[str, Any] = {
        "schema_version": "1.0",
        "read_only": True,
        "core_config": core_info,
        "controller": {
            "url": controller,
            "ok": ctrl_err is None,
            "secret_source": secret_source,
            "error": ctrl_err,
            "total_proxies": len(proxies_map),
        },
        "groups": groups_summary,
        "target": None,
        "rule_match": None,
        "probes": None,
        "logs": None,
        "doctor": None,
        "hints": [],
    }

    if target:
        parsed_target = parse_target(target)
        report["target"] = parsed_target

        rules_list: list[str] = []
        rules_source = "none"
        if isinstance(core_data, dict) and core_data.get("rules"):
            rules_list = [str(r) for r in core_data["rules"]]
            rules_source = "config"
        elif ctrl_err is None:
            api_rules, _ = controller_get_json(
                controller,
                "/rules",
                secret=resolved_secret,
                timeout=timeout,
            )
            if isinstance(api_rules, dict):
                rules_list = normalize_controller_rules(api_rules)
                rules_source = "controller:/rules"

        rm = match_rules(rules_list, parsed_target["host"], proxies_map=proxies_map)
        rm["rules_source"] = rules_source
        report["rule_match"] = rm

        proxy_probe = run_curl_probe(parsed_target["url"], proxy=proxy, timeout=timeout)
        direct_probe = run_curl_probe(parsed_target["url"], proxy=None, timeout=timeout)
        report["probes"] = {
            "proxy": proxy_probe,
            "direct": direct_probe,
        }

        effective_logs_dir = logs_dir
        if effective_logs_dir is None and config_path is not None:
            effective_logs_dir = config_path.parent / "logs"
        report["logs"] = inspect_recent_logs(
            effective_logs_dir,
            host=parsed_target["host"],
            node=rm.get("resolved_node"),
        )

    if doctor:
        report["doctor"] = run_doctor(core_data)

    report["hints"] = generate_hints(report)
    return report
