"""Cross-platform read-only TUN x Tailscale conflict doctor."""
from __future__ import annotations

import ipaddress
import re
import subprocess
import sys
from typing import Any, Callable

TAILSCALE_CGNAT = ipaddress.ip_network("100.64.0.0/10")
_TUNNEL_IFACE_RE = re.compile(r"^(?:utun\d*|tailscale\d*|ts\d+|tun\d+|wg\d+)$", re.IGNORECASE)
_PHYSICAL_IFACE_RE = re.compile(r"^(?:en\d+|eth\d+|ens\d+|enp\w+|wlan\d+|wlp\w+|bond\d+|bridge\d+)$", re.IGNORECASE)


def _parse_macos_destination(dest: str) -> ipaddress.IPv4Network | None:
    """Parse macOS netstat -rn -f inet destination shorthand (e.g. '100.64/10', '100.64.0.1')."""
    token = dest.strip()
    if not token or token == "default":
        return None
    if "/" in token:
        addr_part, prefix_str = token.split("/", 1)
        if not prefix_str.isdigit():
            return None
        octets = addr_part.split(".")
        if len(octets) > 4 or any(not o.isdigit() for o in octets):
            return None
        while len(octets) < 4:
            octets.append("0")
        try:
            return ipaddress.IPv4Network(f"{'.'.join(octets)}/{int(prefix_str)}", strict=False)
        except ValueError:
            return None
    try:
        ip = ipaddress.IPv4Address(token)
        return ipaddress.IPv4Network(f"{ip}/32", strict=False)
    except ValueError:
        return None


def parse_macos_routes(text: str) -> list[dict[str, Any]]:
    """Parse `netstat -rn -f inet` output into structured IPv4 route records."""
    routes: list[dict[str, Any]] = []
    in_inet = False
    for raw_line in text.splitlines():
        line = raw_line.strip()
        if not line:
            continue
        if line.startswith("Internet:"):
            in_inet = True
            continue
        if line.startswith("Internet6:"):
            in_inet = False
            continue
        if line.startswith("Destination"):
            in_inet = True
            continue
        if not in_inet:
            # Allow test snippets that omit the 'Internet:' header.
            parts = line.split()
            if len(parts) < 4:
                continue
            if _parse_macos_destination(parts[0]) is None and parts[0] != "default":
                continue
        else:
            parts = line.split()
            if len(parts) < 4:
                continue
        dest = parts[0]
        gateway = parts[1]
        flags = parts[2]
        netif = parts[3]
        net = _parse_macos_destination(dest)
        routes.append({
            "destination": dest,
            "cidr": str(net) if net is not None else None,
            "gateway": gateway,
            "flags": flags,
            "interface": netif,
            "raw": line,
        })
    return routes


def parse_linux_routes(text: str) -> list[dict[str, Any]]:
    """Parse `ip route` output into structured IPv4 route records."""
    routes: list[dict[str, Any]] = []
    for raw_line in text.splitlines():
        line = raw_line.strip()
        if not line:
            continue
        tokens = line.split()
        if not tokens:
            continue
        dest = tokens[0]
        if dest in {"local", "broadcast", "unreachable", "blackhole", "prohibit", "throw"}:
            if len(tokens) < 2:
                continue
            dest = tokens[1]
        net: ipaddress.IPv4Network | None = None
        if dest != "default":
            try:
                net = ipaddress.IPv4Network(dest, strict=False)
            except ValueError:
                net = None
        gateway = None
        netif = None
        metric = None
        for i, tok in enumerate(tokens):
            if tok == "via" and i + 1 < len(tokens):
                gateway = tokens[i + 1]
            elif tok == "dev" and i + 1 < len(tokens):
                netif = tokens[i + 1]
            elif tok == "metric" and i + 1 < len(tokens):
                metric = tokens[i + 1]
        routes.append({
            "destination": dest,
            "cidr": str(net) if net is not None else None,
            "gateway": gateway or "link",
            "interface": netif or "",
            "metric": metric,
            "raw": line,
        })
    return routes


def _is_tunnel_interface(iface: str) -> bool:
    return bool(_TUNNEL_IFACE_RE.match(iface.strip()))


def _is_physical_interface(iface: str) -> bool:
    return bool(_PHYSICAL_IFACE_RE.match(iface.strip()))


def _is_ip_gateway(gateway: str) -> bool:
    gw = gateway.strip()
    if not gw or gw.startswith("link#") or gw == "link":
        return False
    try:
        ipaddress.ip_address(gw)
        return True
    except ValueError:
        return False


def analyze_tailscale_routes(routes: list[dict[str, Any]], *, platform_name: str) -> dict[str, Any]:
    """Inspect parsed IPv4 routes for 100.64.0.0/10 TUN skip-list conflicts overriding Tailscale."""
    cgnat_routes: list[dict[str, Any]] = []
    tailscale_tunnel_routes: list[dict[str, Any]] = []
    conflicting_routes: list[dict[str, Any]] = []

    for r in routes:
        cidr = r.get("cidr")
        if not cidr:
            continue
        try:
            net = ipaddress.IPv4Network(cidr, strict=False)
        except ValueError:
            continue
        if not net.overlaps(TAILSCALE_CGNAT):
            continue
        # Only inspect routes within or equal to 100.64.0.0/10 (ignore broader supernets like 0.0.0.0/0).
        if net.prefixlen < TAILSCALE_CGNAT.prefixlen:
            continue
        cgnat_routes.append(r)
        iface = str(r.get("interface") or "")
        gateway = str(r.get("gateway") or "")
        if _is_tunnel_interface(iface):
            tailscale_tunnel_routes.append(r)
        elif _is_physical_interface(iface) or _is_ip_gateway(gateway):
            conflicting_routes.append(r)

    findings: list[str] = []
    recommendations: list[str] = []
    status = "ok"

    if conflicting_routes:
        status = "conflict"
        for cr in conflicting_routes:
            findings.append(
                f"Route {cr['cidr']} points to gateway={cr.get('gateway')} via interface={cr.get('interface')} "
                "(likely injected by proxy TUN skip-list, overriding Tailscale utun/tailscale0)."
            )
        recommendations.append(
            "Remove 100.64.0.0/10 from your proxy client's TUN skip-proxy / bypass-route list "
            "(or disable auto-route bypass for CGNAT) so Tailscale's utun/tailscale0 owns 100.64.0.0/10."
        )
        recommendations.append(
            "Keep Tailscale control plane traffic direct via rules + fake-ip-filter instead of TUN route-bypass."
        )
    elif not tailscale_tunnel_routes:
        status = "no_tailscale_route"
        findings.append("No 100.64.0.0/10 route found on a tunnel interface (Tailscale may not be running).")

    return {
        "platform": platform_name,
        "status": status,
        "cgnat_routes": cgnat_routes,
        "tailscale_routes": tailscale_tunnel_routes,
        "conflicting_routes": conflicting_routes,
        "findings": findings,
        "recommendations": recommendations,
    }


def collect_system_routes(
    *,
    platform: str | None = None,
    runner: Callable[..., subprocess.CompletedProcess[str]] = subprocess.run,
) -> tuple[str | None, str | None]:
    """Read host IPv4 routing table in read-only mode."""
    eff = platform if platform is not None else sys.platform
    if eff == "darwin":
        cmd = ["netstat", "-rn", "-f", "inet"]
    elif eff.startswith("linux"):
        cmd = ["ip", "-4", "route", "show"]
    else:
        return None, f"unsupported platform for route inspection: {eff}"

    try:
        proc = runner(cmd, capture_output=True, text=True, timeout=5)
    except (OSError, subprocess.SubprocessError) as exc:
        return None, f"failed to run {' '.join(cmd)}: {exc}"
    if proc.returncode != 0:
        detail = (proc.stderr or proc.stdout or f"exit code {proc.returncode}").strip()
        return None, f"{' '.join(cmd)} failed: {detail}"
    return proc.stdout, None


def _matches_controlplane_filter(entry: str) -> bool:
    s = entry.strip().lower()
    return s in {
        "controlplane.tailscale.com",
        "*.tailscale.com",
        "+.tailscale.com",
        "tailscale.com",
    }


def _matches_controlplane_direct_rule(rule: str) -> bool:
    parts = [p.strip() for p in str(rule).split(",")]
    if len(parts) < 3:
        return False
    rtype = parts[0].upper()
    payload = parts[1].lower()
    target = parts[2].upper()
    if target != "DIRECT":
        return False
    if rtype == "DOMAIN" and payload == "controlplane.tailscale.com":
        return True
    if rtype == "DOMAIN-SUFFIX" and payload in {"tailscale.com", "controlplane.tailscale.com"}:
        return True
    return False


def check_config_tailscale_hygiene(core_data: dict[str, Any] | None) -> dict[str, Any]:
    """Verify whether config YAML covers controlplane.tailscale.com in fake-ip-filter and DIRECT rules."""
    if not isinstance(core_data, dict):
        return {
            "status": "skipped",
            "has_fake_ip_filter": None,
            "has_direct_rule": None,
            "missing_items": [],
            "recommendations": [],
        }

    dns = core_data.get("dns") if isinstance(core_data.get("dns"), dict) else {}
    filters = [str(x) for x in (dns.get("fake-ip-filter") or [])]
    rules = [str(x) for x in (core_data.get("rules") or [])]

    has_filter = any(_matches_controlplane_filter(item) for item in filters)
    has_direct = any(_matches_controlplane_direct_rule(item) for item in rules)

    missing: list[str] = []
    recs: list[str] = []
    if not has_filter:
        missing.append("dns.fake-ip-filter: controlplane.tailscale.com")
        recs.append("Add 'controlplane.tailscale.com' to dns.fake-ip-filter so Tailscale control plane avoids fake-ip.")
    if not has_direct:
        missing.append("rules: DOMAIN,controlplane.tailscale.com,DIRECT")
        recs.append("Prepend 'DOMAIN,controlplane.tailscale.com,DIRECT' to rules so Tailscale handshake bypasses proxy.")

    return {
        "status": "ok" if not missing else "warning",
        "has_fake_ip_filter": has_filter,
        "has_direct_rule": has_direct,
        "missing_items": missing,
        "recommendations": recs,
    }


def run_doctor(
    core_data: dict[str, Any] | None = None,
    *,
    platform: str | None = None,
    route_text: str | None = None,
    runner: Callable[..., subprocess.CompletedProcess[str]] = subprocess.run,
) -> dict[str, Any]:
    """Run read-only TUN x Tailscale conflict doctor across routing table and optional config."""
    eff = platform if platform is not None else sys.platform
    route_error: str | None = None
    raw_routes = route_text
    if raw_routes is None:
        raw_routes, route_error = collect_system_routes(platform=eff, runner=runner)

    if route_error is not None or raw_routes is None:
        route_check: dict[str, Any] = {
            "platform": eff,
            "status": "unavailable",
            "cgnat_routes": [],
            "tailscale_routes": [],
            "conflicting_routes": [],
            "findings": [route_error or "route table unavailable"],
            "recommendations": [],
        }
    else:
        parsed = parse_macos_routes(raw_routes) if eff == "darwin" else parse_linux_routes(raw_routes)
        route_check = analyze_tailscale_routes(parsed, platform_name=eff)

    config_check = check_config_tailscale_hygiene(core_data)

    issues: list[str] = []
    recommendations: list[str] = []
    if route_check["status"] == "conflict":
        issues.extend(route_check["findings"])
        recommendations.extend(route_check["recommendations"])
    if config_check["status"] == "warning":
        issues.extend(f"Config missing {item}" for item in config_check["missing_items"])
        recommendations.extend(config_check["recommendations"])

    if issues:
        overall = "issue_detected"
    elif route_check["status"] == "unavailable":
        overall = "partial"
    else:
        overall = "ok"

    return {
        "status": overall,
        "platform": eff,
        "route_check": route_check,
        "config_check": config_check,
        "issues": issues,
        "recommendations": recommendations,
    }
