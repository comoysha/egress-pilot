"""Hysteresis state machine, atomic persistence, and probe->failover health bridge."""
from __future__ import annotations

import dataclasses
import json
import logging
import os
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

from . import checks as checks_mod
from . import notifier

log = logging.getLogger("egress_pilot.probe")

ROUNDS_FILE_NAME = "rounds.jsonl"
STATE_FILE_NAME = "state.json"
HEALTH_FILE_NAME = "health.json"
MAX_LINES = 10


def utc_now() -> datetime:
    return datetime.now(timezone.utc)


def fmt_time(dt: datetime) -> str:
    return dt.astimezone(timezone.utc).strftime("%Y-%m-%d %H:%M:%S UTC")


def fmt_duration(seconds: float) -> str:
    seconds = max(0, int(seconds))
    if seconds < 60:
        return f"{seconds}s"
    minutes, sec = divmod(seconds, 60)
    if minutes < 60:
        return f"{minutes}m {sec}s" if sec else f"{minutes}m"
    hours, minutes = divmod(minutes, 60)
    return f"{hours}h {minutes}m" if minutes else f"{hours}h"


@dataclasses.dataclass
class State:
    """Persisted probe hysteresis state."""

    status: str = "up"
    since: str = ""
    pending_status: str = ""
    pending_count: int = 0
    rounds: int = 0
    last_round: str = ""
    last_failed: list[str] = dataclasses.field(default_factory=list)

    @classmethod
    def load(cls, path: Path) -> "State":
        if not path.exists():
            return cls(since=fmt_time(utc_now()))
        try:
            data = json.loads(path.read_text(encoding="utf-8"))
        except (OSError, json.JSONDecodeError) as exc:
            log.warning("state file unreadable (%s), starting fresh", type(exc).__name__)
            return cls(since=fmt_time(utc_now()))
        known = {f.name for f in dataclasses.fields(cls)}
        return cls(**{k: v for k, v in data.items() if k in known})

    def save(self, path: Path) -> None:
        path.parent.mkdir(parents=True, exist_ok=True)
        tmp = path.with_suffix(".json.tmp")
        tmp.write_text(
            json.dumps(dataclasses.asdict(self), ensure_ascii=False, indent=2),
            encoding="utf-8",
        )
        os.replace(tmp, path)

    def since_dt(self) -> datetime:
        try:
            return datetime.strptime(self.since[:19], "%Y-%m-%d %H:%M:%S").replace(tzinfo=timezone.utc)
        except (ValueError, TypeError):
            return utc_now()


def append_round(
    path: Path,
    started: datetime,
    failed_keys: list[str],
    *,
    stages: dict[str, str] | None = None,
    latencies: dict[str, int] | None = None,
    event: str = "",
) -> None:
    """Append one round observation to rounds.jsonl for dashboard aggregation."""
    row: dict[str, Any] = {
        "t": started.astimezone(timezone.utc).strftime("%Y-%m-%d %H:%M:%S"),
        "fail": failed_keys,
    }
    if stages:
        row["stages"] = stages
    if latencies:
        row["lat"] = latencies
    if event:
        row["ev"] = event
    try:
        path.parent.mkdir(parents=True, exist_ok=True)
        with path.open("a", encoding="utf-8") as fh:
            fh.write(json.dumps(row, ensure_ascii=False) + "\n")
    except OSError as exc:
        log.warning("round log write failed (%s)", type(exc).__name__)


def write_health_snapshot(
    path: Path,
    results: list[checks_mod.CheckResult],
    state: State,
    *,
    unhealthy_nodes: list[str] | None = None,
) -> None:
    """Publish atomic health snapshot consumed by the failover node selector."""
    payload = {
        "updated_at": fmt_time(utc_now()),
        "status": state.status,
        "checks": {
            r.key: {
                "ok": r.ok,
                "latency_ms": r.latency_ms,
                "stage": r.stage,
                "summary": r.summary,
            }
            for r in results
        },
        "unhealthy_nodes": list(unhealthy_nodes or []),
    }
    try:
        path.parent.mkdir(parents=True, exist_ok=True)
        tmp = path.with_suffix(".json.tmp")
        tmp.write_text(json.dumps(payload, ensure_ascii=False, indent=2), encoding="utf-8")
        os.replace(tmp, path)
    except OSError as exc:
        log.warning("health snapshot write failed (%s)", type(exc).__name__)


def _result_lines(results: list[checks_mod.CheckResult], alert_keys: set[str] | None = None) -> str:
    rows: list[str] = []
    for r in results[:MAX_LINES]:
        silent = alert_keys is not None and r.key not in alert_keys and not r.ok
        rows.append(f"- {r.line()}" + (" _(diagnostic only)_" if silent else ""))
    if len(results) > MAX_LINES:
        rows.append(f"- ... {len(results) - MAX_LINES} more omitted")
    return "\n".join(rows)


def build_down_message(
    results: list[checks_mod.CheckResult],
    consecutive: int,
    alert_keys: set[str] | None = None,
) -> dict[str, Any]:
    failed = [r for r in results if not r.ok]
    if alert_keys is not None:
        failed.sort(key=lambda r: r.key not in alert_keys)
    body = [
        f"**Probe Results** ({consecutive} consecutive failures)",
        _result_lines(results, alert_keys),
        "",
        f"**Time**: {fmt_time(utc_now())}",
    ]
    hint = next((r.hint for r in failed if r.hint), "")
    if hint:
        body.append(f"**First Check**: {hint}")
    return {
        "title": "Egress Path Unavailable",
        "markdown": "\n".join(body),
        "level": "error",
        "note": "Alert fires only on state transitions; recovery triggers a green notification.",
    }


def build_up_message(
    results: list[checks_mod.CheckResult],
    state: State,
    failed_before: list[str],
    alert_keys: set[str] | None = None,
) -> dict[str, Any]:
    duration = fmt_duration((utc_now() - state.since_dt()).total_seconds())
    body = [
        f"**Recovered** after ~{duration} downtime",
        "",
        "**Current Checks**",
        _result_lines(results, alert_keys),
        "",
        f"**Time**: {fmt_time(utc_now())}",
    ]
    if failed_before:
        body.append(f"**Previously Failing**: {', '.join(failed_before)}")
    return {
        "title": "Egress Path Recovered",
        "markdown": "\n".join(body),
        "level": "success",
        "note": "Alert fires only on state transitions.",
    }


def run_checks(check_list: list[checks_mod.Check]) -> list[checks_mod.CheckResult]:
    results: list[checks_mod.CheckResult] = []
    for chk in check_list:
        res = chk.run()
        results.append(res)
        log.info(
            "%s %-18s %s (%dms)%s",
            "OK  " if res.ok else "FAIL",
            res.key,
            res.summary,
            res.latency_ms,
            f" [stage={res.stage}]" if res.stage else "",
        )
    return results


def evaluate_once(
    state: State,
    check_list: list[checks_mod.Check],
    *,
    fail_threshold: int,
    recover_threshold: int,
    dry_run: bool,
    state_path: Path,
    alert_keys: list[str] | None = None,
    webhook_url: str = "",
    webhook_type: str = "generic",
    poster: notifier.Poster | None = None,
) -> State:
    """Run one probe round, apply hysteresis, and ACK-gate state transitions."""
    round_started = utc_now()
    results = run_checks(check_list)
    failed_now = [r.name for r in results if not r.ok]
    failed_keys = [r.key for r in results if not r.ok]
    stages = {r.key: r.stage for r in results if not r.ok and r.stage}
    latencies = {r.key: r.latency_ms for r in results}

    alerting: set[str] | None = None
    if alert_keys is not None:
        alerting = {k for k in alert_keys if any(r.key == k for r in results)} or None
    alert_failed = [r.name for r in results if not r.ok and (alerting is None or r.key in alerting)]
    observed = "up" if not alert_failed else "down"

    rounds_path = state_path.parent / ROUNDS_FILE_NAME
    health_path = state_path.parent / HEALTH_FILE_NAME

    state.rounds += 1
    state.last_round = fmt_time(round_started)
    state.last_failed = failed_now

    threshold = fail_threshold if observed == "down" else recover_threshold

    if observed == state.status:
        state.pending_status = ""
        state.pending_count = 0
        if not dry_run:
            state.save(state_path)
            append_round(rounds_path, round_started, failed_keys, stages=stages, latencies=latencies)
            write_health_snapshot(health_path, results, state)
        return state

    if state.pending_status == observed:
        state.pending_count += 1
    else:
        state.pending_status = observed
        state.pending_count = 1

    log.info("candidate transition %s -> %s (%d/%d)", state.status, observed, state.pending_count, threshold)

    if state.pending_count < threshold:
        if not dry_run:
            state.save(state_path)
            append_round(rounds_path, round_started, failed_keys, stages=stages, latencies=latencies)
            write_health_snapshot(health_path, results, state)
        return state

    message = (
        build_down_message(results, state.pending_count, alerting)
        if observed == "down"
        else build_up_message(results, state, failed_now, alerting)
    )

    if dry_run:
        log.info("[dry-run] would send alert: %s", message["title"])
        return state

    # ACK-gated transition: if webhook delivery is enabled and fails, retain old state so next round retries.
    if webhook_url or poster is not None:
        delivered = notifier.send_alert(
            message["title"],
            message["markdown"],
            level=message["level"],
            note=message["note"],
            webhook_url=webhook_url,
            webhook_type=webhook_type,
            poster=poster,
        )
        if not delivered:
            log.warning("alert delivery not confirmed, holding state for retry")
            state.save(state_path)
            append_round(rounds_path, round_started, failed_keys, stages=stages, latencies=latencies)
            write_health_snapshot(health_path, results, state)
            return state

    state.status = observed
    state.since = fmt_time(utc_now())
    state.pending_status = ""
    state.pending_count = 0
    state.save(state_path)
    append_round(rounds_path, round_started, failed_keys, stages=stages, latencies=latencies, event=observed)
    write_health_snapshot(health_path, results, state)
    return state
