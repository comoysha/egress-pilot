"""Zero-dependency HTTP dashboard server and metrics aggregator for EgressPilot."""
from __future__ import annotations

import json
import math
import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from typing import Any

from . import checks as checks_mod
from . import state as state_mod

PAGE_FILE = Path(__file__).resolve().parent / "dashboard.html"
DEFAULT_PORT = 8793
RECENT_EVENTS = 30
PALETTE = ["#2a78d6", "#eb6834", "#1baf7a", "#eda100", "#8b5cf6", "#ec4899"]


def read_rounds(path: Path) -> list[dict[str, Any]]:
    """Read rounds.jsonl tolerating empty or truncated lines."""
    if not path.exists():
        return []
    rows: list[dict[str, Any]] = []
    with path.open(encoding="utf-8") as fh:
        for raw in fh:
            line = raw.strip()
            if not line:
                continue
            try:
                row = json.loads(line)
            except json.JSONDecodeError:
                continue
            if isinstance(row, dict) and isinstance(row.get("t"), str):
                rows.append(row)
    return rows


def _p95(values: list[int]) -> int:
    if not values:
        return 0
    ordered = sorted(values)
    idx = max(0, math.ceil(0.95 * len(ordered)) - 1)
    return ordered[idx]


def aggregate(
    rows: list[dict[str, Any]],
    *,
    alert_keys: set[str] | None = None,
    known_keys: list[str] | None = None,
) -> tuple[list[dict[str, Any]], list[dict[str, Any]], dict[str, dict[str, Any]]]:
    """Aggregate daily counts, incident events, and per-check SLA/latency/stage metrics."""
    days: dict[str, dict[str, Any]] = {}
    events: list[dict[str, Any]] = []
    down_at: str | None = None

    discovered_keys: list[str] = list(known_keys or [])
    seen_keys = set(discovered_keys)
    lat_samples: dict[str, list[int]] = {}
    fail_totals: dict[str, int] = {}
    stage_totals: dict[str, dict[str, int]] = {}
    total_rounds = len(rows)

    for row in rows:
        date = row["t"][:10]
        day = days.setdefault(
            date,
            {"date": date, "rounds": 0, "fail": {}, "pushes": 0, "any_fail": 0, "silent_only": 0},
        )
        failed = [k for k in row.get("fail", []) if isinstance(k, str)]
        day["rounds"] += 1
        if failed:
            day["any_fail"] += 1
        for key in failed:
            if key not in seen_keys:
                seen_keys.add(key)
                discovered_keys.append(key)
            day["fail"][key] = day["fail"].get(key, 0) + 1
            fail_totals[key] = fail_totals.get(key, 0) + 1

        if alert_keys is not None and failed and not any(k in alert_keys for k in failed):
            day["silent_only"] += 1

        lat_map = row.get("lat") or {}
        if isinstance(lat_map, dict):
            for key, ms in lat_map.items():
                if isinstance(key, str) and isinstance(ms, (int, float)):
                    if key not in seen_keys:
                        seen_keys.add(key)
                        discovered_keys.append(key)
                    lat_samples.setdefault(key, []).append(int(ms))

        stages_map = row.get("stages") or {}
        if isinstance(stages_map, dict):
            for key, stage in stages_map.items():
                if isinstance(key, str) and isinstance(stage, str) and stage:
                    bucket = stage_totals.setdefault(key, {})
                    bucket[stage] = bucket.get(stage, 0) + 1

        ev = row.get("ev")
        if ev == "down":
            day["pushes"] += 1
            down_at = row["t"]
            events.append({"t": row["t"], "ev": "down", "fail": failed})
        elif ev == "up":
            events.append({"t": row["t"], "ev": "up", "since": down_at})
            down_at = None

    metrics: dict[str, dict[str, Any]] = {}
    for key in discovered_keys:
        fails = fail_totals.get(key, 0)
        sla = round(((total_rounds - fails) / total_rounds) * 100, 2) if total_rounds else 100.0
        samples = lat_samples.get(key, [])
        avg_ms = round(sum(samples) / len(samples)) if samples else 0
        metrics[key] = {
            "total_rounds": total_rounds,
            "failures": fails,
            "sla_pct": max(0.0, sla),
            "avg_ms": avg_ms,
            "p95_ms": _p95(samples),
            "stages": stage_totals.get(key, {}),
        }

    return [days[d] for d in sorted(days)], events[-RECENT_EVENTS:], metrics


class RoundsCache:
    """Only re-aggregate rounds.jsonl when file size or mtime changes."""

    def __init__(self) -> None:
        self._lock = threading.Lock()
        self._sig: tuple[Path, int, int] | None = None
        self._value: tuple[list[dict[str, Any]], list[dict[str, Any]], dict[str, dict[str, Any]]] = (
            [],
            [],
            {},
        )

    def get(
        self,
        path: Path,
        *,
        alert_keys: set[str] | None = None,
        known_keys: list[str] | None = None,
    ) -> tuple[list[dict[str, Any]], list[dict[str, Any]], dict[str, dict[str, Any]]]:
        try:
            st = path.stat()
            sig: tuple[Path, int, int] | None = (path.resolve(), st.st_mtime_ns, st.st_size)
        except OSError:
            sig = None
        with self._lock:
            if sig != self._sig or sig is None:
                self._value = aggregate(
                    read_rounds(path),
                    alert_keys=alert_keys,
                    known_keys=known_keys,
                )
                self._sig = sig
            return self._value


CACHE = RoundsCache()


def build_payload(
    *,
    config_path: Path | None = None,
    state_dir: Path | None = None,
    failover_log_dir: Path | None = None,
    demo_mode: bool = False,
) -> dict[str, Any]:
    """Build complete dashboard JSON response."""
    names: dict[str, str] = {}
    active: list[str] = []
    alert: list[str] = []
    interval = 60
    fail_threshold = 3
    recover_threshold = 2
    effective_state_dir = state_dir or Path("./state")
    effective_flog_dir = failover_log_dir

    if config_path is not None and config_path.exists():
        cfg = checks_mod.load_probe_config(config_path)
        names = {c.key: c.name for c in cfg.checks}
        active = [c.key for c in cfg.checks]
        alert = list(cfg.alert_keys) or list(active)
        interval = cfg.settings.interval_seconds
        fail_threshold = cfg.settings.fail_threshold
        recover_threshold = cfg.settings.recover_threshold
        if state_dir is None:
            effective_state_dir = cfg.settings.state_dir
        if effective_flog_dir is None:
            effective_flog_dir = cfg.settings.failover_log_dir

    rounds_file = effective_state_dir / state_mod.ROUNDS_FILE_NAME
    state_file = effective_state_dir / state_mod.STATE_FILE_NAME
    alert_set = set(alert) if alert else None

    days, events, metrics = CACHE.get(
        rounds_file,
        alert_keys=alert_set,
        known_keys=active,
    )
    st = state_mod.State.load(state_file)

    all_keys = list(active)
    for k in metrics:
        if k not in all_keys:
            all_keys.append(k)
    if not alert and all_keys:
        alert = list(all_keys)

    series = [
        {
            "key": k,
            "name": names.get(k, k),
            "color": PALETTE[idx % len(PALETTE)],
            "alert": k in alert,
        }
        for idx, k in enumerate(all_keys)
    ]

    failover_summary: dict[str, Any] = {}
    if effective_flog_dir is not None:
        from ..failover import diagnostics as failover_diag

        failover_summary = failover_diag.summarize_activity(effective_flog_dir)

    return {
        "generated": state_mod.fmt_time(state_mod.utc_now()),
        "today": state_mod.utc_now().strftime("%Y-%m-%d"),
        "demo": demo_mode,
        "status": {
            "status": st.status,
            "since": st.since,
            "last_round": st.last_round,
            "last_failed": st.last_failed,
            "pending_status": st.pending_status,
            "pending_count": st.pending_count,
            "rounds": st.rounds,
        },
        "config": {
            "interval": interval,
            "fail_threshold": fail_threshold,
            "recover_threshold": recover_threshold,
            "alert": alert,
            "silent": [k for k in all_keys if k not in alert],
        },
        "series": series,
        "metrics": metrics,
        "days": days,
        "events": events,
        "failover": failover_summary,
    }


def make_handler(
    *,
    config_path: Path | None = None,
    state_dir: Path | None = None,
    failover_log_dir: Path | None = None,
    demo_mode: bool = False,
):
    class Handler(BaseHTTPRequestHandler):
        def _send(self, status: int, body: bytes, content_type: str) -> None:
            self.send_response(status)
            self.send_header("Content-Type", content_type)
            self.send_header("Content-Length", str(len(body)))
            self.send_header("Cache-Control", "no-store")
            self.end_headers()
            self.wfile.write(body)

        def do_GET(self) -> None:  # noqa: N802
            path = self.path.split("?", 1)[0]
            try:
                if path == "/":
                    self._send(200, PAGE_FILE.read_bytes(), "text/html; charset=utf-8")
                elif path == "/api/data":
                    payload = build_payload(
                        config_path=config_path,
                        state_dir=state_dir,
                        failover_log_dir=failover_log_dir,
                        demo_mode=demo_mode,
                    )
                    self._send(200, json.dumps(payload, ensure_ascii=False).encode("utf-8"), "application/json; charset=utf-8")
                elif path == "/healthz":
                    self._send(200, b'{"ok":true}', "application/json; charset=utf-8")
                else:
                    self._send(404, b"not found", "text/plain; charset=utf-8")
            except Exception as exc:  # noqa: BLE001
                msg = f"dashboard error: {type(exc).__name__}"
                self._send(500, msg.encode("utf-8"), "text/plain; charset=utf-8")

        def log_message(self, fmt: str, *args: Any) -> None:
            pass

    return Handler


def serve_dashboard(
    *,
    host: str = "127.0.0.1",
    port: int = DEFAULT_PORT,
    config_path: Path | None = None,
    state_dir: Path | None = None,
    failover_log_dir: Path | None = None,
    demo_mode: bool = False,
) -> int:
    """Start the dashboard HTTP server and block until KeyboardInterrupt."""
    handler = make_handler(
        config_path=config_path,
        state_dir=state_dir,
        failover_log_dir=failover_log_dir,
        demo_mode=demo_mode,
    )
    server = ThreadingHTTPServer((host, port), handler)
    print(f"EgressPilot dashboard running at http://{host}:{port}", flush=True)
    try:
        server.serve_forever()
    except KeyboardInterrupt:
        pass
    finally:
        server.server_close()
    return 0
