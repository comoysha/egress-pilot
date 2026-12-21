"""Human-readable terminal formatter and Agent-ready JSON serializer for diagnose reports."""
from __future__ import annotations

import json
from typing import Any


def _format_probe_block(label: str, probe: dict[str, Any]) -> list[str]:
    lines: list[str] = []
    status = probe.get("status_code")
    t_total = probe.get("time_total_s")
    t_str = f"{t_total:.3f}s" if isinstance(t_total, (int, float)) else "-"
    if status:
        summary = f"HTTP {status}  time={t_str}"
    else:
        summary = f"FAILED (rc={probe.get('returncode')})  time={t_str}"
    if probe.get("remote_ip"):
        summary += f"  ip={probe['remote_ip']}"
    lines.append(f"  {label}: {summary}")

    if probe.get("redirect_chain"):
        chain_parts = [f"{h['status']} -> {h['location']}" for h in probe["redirect_chain"]]
        lines.append(f"    redirects: {' | '.join(chain_parts)}")
    headers = probe.get("headers") or {}
    if headers:
        hdr_str = ", ".join(f"{k}={v}" for k, v in headers.items())
        lines.append(f"    headers: {hdr_str}")
    if probe.get("error"):
        lines.append(f"    error: {probe['error']}")
    return lines


def format_text_report(report: dict[str, Any]) -> str:
    """Render a read-only diagnosis report as a concise terminal summary."""
    out: list[str] = ["=== EgressPilot Read-Only Diagnosis ==="]

    core = report.get("core_config") or {}
    out.append("[1. Config]")
    if core.get("exists"):
        ver = core.get("version") or "(no version header)"
        out.append(f"  file: {core['path']}")
        out.append(f"  version: {ver}")
        out.append(f"  mtime: {core.get('mtime')} ({core.get('age')})")
        out.append(
            f"  mode={core.get('mode')}  mixed-port={core.get('mixed_port')}  "
            f"groups={core.get('groups_count')}  rules={core.get('rules_count')}"
        )
        if core.get("error"):
            out.append(f"  parse warning: {core['error']}")
    elif core.get("path"):
        out.append(f"  not found: {core['path']}")
    else:
        out.append("  (no --config specified)")

    ctrl = report.get("controller") or {}
    out.append("")
    out.append("[2. Policy Groups]")
    if not ctrl.get("ok"):
        out.append(f"  Controller unreachable ({ctrl.get('url')}): {ctrl.get('error')}")
    else:
        out.append(
            f"  Controller: {ctrl.get('url')} (OK, proxies={ctrl.get('total_proxies')}, "
            f"auth={ctrl.get('secret_source')})"
        )
        groups = report.get("groups") or []
        if not groups:
            out.append("  (no policy groups found)")
        for g in groups:
            gtype = g.get("type") or "?"
            now = g.get("now") or "-"
            chain = g.get("chain") or []
            if len(chain) > 2:
                out.append(f"  - {g['name']} [{gtype}]: {' -> '.join(chain[1:])}")
            else:
                out.append(f"  - {g['name']} [{gtype}]: {now}")

    target = report.get("target")
    if target:
        rm = report.get("rule_match") or {}
        out.append("")
        out.append("[3. Rule Match]")
        out.append(f"  target: {target['url']} (host={target['host']}, rules={rm.get('rules_source')})")
        if rm.get("conditional_matches"):
            out.append("  conditional rules (process/network-dependent):")
            for cm in rm["conditional_matches"][:5]:
                out.append(f"    #{cm['index']} {cm['rule']} ({cm['note']})")
        if rm.get("dynamic_rules_passed"):
            preview = "; ".join(f"#{d['index']} {d['rule']}" for d in rm["dynamic_rules_passed"][:3])
            out.append(f"  dynamic rules passed: {preview}")
        matched = rm.get("matched")
        if matched:
            out.append(f"  first static match: #{matched['index']} {matched['rule']}")
            chain = rm.get("chain") or []
            if chain:
                out.append(f"  policy chain: {' -> '.join(chain)}")
        else:
            out.append("  first static match: (none)")

        probes = report.get("probes") or {}
        out.append("")
        out.append("[4. Proxy vs Direct Probe]")
        if probes.get("proxy"):
            out.extend(_format_probe_block(f"Proxy ({probes['proxy'].get('proxy')})", probes["proxy"]))
        if probes.get("direct"):
            out.extend(_format_probe_block("Direct (--noproxy '*')", probes["direct"]))

        logs = report.get("logs") or {}
        out.append("")
        out.append("[5. Recent Logs]")
        if logs.get("error"):
            out.append(f"  {logs['error']} ({logs.get('logs_dir')})")
        else:
            out.append(
                f"  file: {logs.get('log_file')} "
                f"(mtime={logs.get('mtime')}, filtered_noise={logs.get('filtered_noise_count')})"
            )
            host_lines = logs.get("host_matches") or []
            node_lines = logs.get("node_matches") or []
            for ln in host_lines:
                out.append(f"    [host] {ln}")
            for ln in node_lines:
                out.append(f"    [node] {ln}")
            if not host_lines and not node_lines:
                out.append("  no matching error entries")

    doctor = report.get("doctor")
    if doctor:
        out.append("")
        out.append("[Doctor: TUN x Tailscale]")
        out.append(f"  status: {doctor.get('status')} (platform={doctor.get('platform')})")
        rc = doctor.get("route_check") or {}
        out.append(f"  route check: {rc.get('status')}")
        for f in rc.get("findings") or []:
            out.append(f"    - {f}")
        cc = doctor.get("config_check") or {}
        out.append(f"  config check: {cc.get('status')}")
        for item in cc.get("missing_items") or []:
            out.append(f"    - missing {item}")

    hints = report.get("hints") or []
    if hints:
        out.append("")
        out.append("[Hints]")
        for h in hints:
            out.append(f"  * {h}")

    return "\n".join(out)


def format_json_report(report: dict[str, Any]) -> str:
    """Serialize diagnosis report to stable, machine-readable JSON for AI agents."""
    return json.dumps(report, ensure_ascii=False, indent=2)
