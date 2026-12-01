"""Sanitized per-attempt diagnostic logs (0600) and TSV activity aggregation."""
from __future__ import annotations

import datetime
import json
import os
import re
from pathlib import Path
from typing import Any, Mapping

from . import policy


def default_log_dir(env: Mapping[str, str] | None = None) -> Path:
    e = os.environ if env is None else env
    configured = (e.get("EGRESS_LOG_DIR") or "").strip()
    if configured:
        return Path(configured)
    return Path.home() / ".local" / "share" / "egress-pilot" / "logs"


def summarize(text: str) -> dict[str, Any]:
    """Extract only failure classification and numeric curl/HTTP codes."""
    return {
        "classification": policy.classify_failure(text),
        "curl_codes": sorted(set(re.findall(r"\bcurl (\d{1,3})\b", text, re.I))),
        "http_codes": sorted(
            {
                code
                for pair in re.findall(
                    r"\bHTTP(?:/\d+(?:\.\d+)?)?\s+(\d{3})\b|returned error:\s*(\d{3})\b",
                    text,
                    re.I,
                )
                for code in pair
                if code
            }
        ),
    }


def record_attempt(
    stderr_path: str | Path,
    code: int,
    started_at: str,
    elapsed: float,
    *,
    operation_id: str,
    attempt: int,
    log_dir: Path | None = None,
) -> None:
    """Write sanitized per-attempt JSON atomically with 0600 exclusive permissions."""
    if not re.fullmatch(r"[a-f0-9]{32}", operation_id):
        return
    try:
        with open(stderr_path, "rb") as stream:
            stream.seek(0, 2)
            stream.seek(max(0, stream.tell() - 65536))
            error = stream.read(65536).decode("utf-8", "replace")
        directory = (log_dir or default_log_dir()) / "diagnostics"
        directory.mkdir(mode=0o700, parents=True, exist_ok=True)
        os.chmod(directory, 0o700)
        payload = {
            "operation_id": operation_id,
            "attempt": attempt,
            "pid": os.getpid(),
            "started_at": started_at,
            "ended_at": datetime.datetime.now(datetime.timezone.utc).isoformat(),
            "elapsed": round(elapsed, 4),
            "exit_code": code,
            **summarize(error),
        }
        if code == 0:
            payload["classification"] = "success"
        target = directory / f"{operation_id}-{attempt}.json"
        fd = os.open(target, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
        with os.fdopen(fd, "w", encoding="utf-8") as stream:
            json.dump(payload, stream, ensure_ascii=False)
            stream.write("\n")
    except (OSError, ValueError):
        pass  # Diagnostics must never break the wrapped CLI command


def append_activity(
    event: str,
    label: str,
    attempt: int,
    code: int,
    *,
    log_dir: Path | None = None,
    operation_id: str = "external",
) -> None:
    """Append one 7-column TSV telemetry row without arguments, URLs, or credentials."""
    try:
        directory = log_dir or default_log_dir()
        directory.mkdir(mode=0o700, parents=True, exist_ok=True)
        os.chmod(directory, 0o700)
        now = datetime.datetime.now(datetime.timezone.utc)
        tsv_path = directory / f"{now.strftime('%Y-%m')}.tsv"
        row = (
            f"{now.strftime('%Y-%m-%dT%H:%M:%SZ')}\t{event}\t{label}\t"
            f"{attempt}\t{code}\t{os.getpid()}\t{operation_id or 'external'}\n"
        )
        fd = os.open(tsv_path, os.O_WRONLY | os.O_CREAT | os.O_APPEND, 0o600)
        with os.fdopen(fd, "a", encoding="utf-8") as stream:
            stream.write(row)
    except OSError:
        pass


def summarize_activity(log_dir: Path | None = None) -> dict[str, Any]:
    """Summarize TSV telemetry for CLI status and dashboard API."""
    root = log_dir or default_log_dir()
    rows: list[list[str]] = []
    if root.exists():
        for path in sorted(root.glob("*.tsv")):
            try:
                text = path.read_text(encoding="utf-8", errors="replace")
            except OSError:
                continue
            for line in text.splitlines():
                parts = line.split("\t")
                if len(parts) in (5, 7):
                    rows.append(parts[:5])

    counts: dict[str, int] = {}
    for row in rows:
        counts[row[1]] = counts.get(row[1], 0) + 1

    first_try_ok = sum(1 for r in rows if r[1] == "success" and r[3] == "1")
    retried_ok = sum(1 for r in rows if r[1] == "success" and r[3] != "1")
    recent = [
        {"ts": r[0], "event": r[1], "tool": r[2], "attempt": r[3], "code": r[4]}
        for r in rows
        if not (r[1] == "success" and r[3] == "1")
    ][-10:]

    return {
        "log_dir": str(root),
        "total_rows": len(rows),
        "first_ts": rows[0][0] if rows else "",
        "last_ts": rows[-1][0] if rows else "",
        "first_try_ok": first_try_ok,
        "retried_ok": retried_ok,
        "counts": counts,
        "recent_events": recent,
    }


def format_status(log_dir: Path | None = None) -> str:
    """Format a concise CLI telemetry summary report."""
    summary = summarize_activity(log_dir)
    lines = [
        "EgressPilot Safe Failover Telemetry",
        f"Log directory: {summary['log_dir']}",
    ]
    if not summary["total_rows"]:
        lines.append("No failover events recorded yet.")
        return "\n".join(lines)
    c = summary["counts"]
    lines.extend([
        f"Window: {summary['first_ts']} -> {summary['last_ts']}",
        f"First-try successes: {summary['first_try_ok']}",
        f"Recovered after retry: {summary['retried_ok']}",
        f"Network failures: {c.get('network_failure', 0)}",
        f"Selector switches ok/fail: {c.get('switch_success', 0)} / {c.get('switch_failure', 0)}",
        f"Cooldown reuse / single-node: {c.get('switch_cooldown', 0)} / {c.get('switch_single', 0)}",
        f"Non-replay write stops / exhausted: {c.get('replay_skipped', 0)} / {c.get('exhausted', 0)}",
        f"Auth / rate-limit / non-network: {c.get('auth_failure', 0)} / {c.get('ratelimit', 0)} / {c.get('non_network_failure', 0)}",
    ])
    if summary["recent_events"]:
        lines.append("Recent non-trivial events:")
        for ev in summary["recent_events"]:
            lines.append(
                f"  {ev['ts']}  {ev['tool']}  {ev['event']}  attempt={ev['attempt']}  exit={ev['code']}"
            )
    return "\n".join(lines)
