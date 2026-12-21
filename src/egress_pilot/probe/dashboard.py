"""Zero-dependency HTTP dashboard server and metrics aggregator for EgressPilot."""
from __future__ import annotations

import json
import math
import re
import threading
import urllib.parse
from dataclasses import dataclass, field
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from typing import Any, Callable

from ..sync import store as sync_store
from ..sync import network as sync_net
from . import checks as checks_mod
from . import state as state_mod

PAGE_FILE = Path(__file__).resolve().parent / "dashboard.html"
DEFAULT_PORT = 8793
RECENT_EVENTS = 30
PALETTE = ["#2a78d6", "#eb6834", "#1baf7a", "#eda100", "#8b5cf6", "#ec4899"]


@dataclass
class SyncService:
    """Configuration and optional mock hooks for the dashboard Subscriptions API."""

    store_file: Path = sync_store.DEFAULT_STORE_FILE
    raw_dir: Path = sync_store.DEFAULT_RAW_DIR
    backups_dir: Path = sync_store.DEFAULT_BACKUPS_DIR
    compiler_config: Path | None = None
    interface_override: str | None = None
    iface_detector: Callable[[str | None], str] | None = None
    fetcher: Callable[..., dict[str, Any]] | None = None
    prober: Callable[..., dict[str, Any]] | None = None
    compiler_runner: Callable[[Path], dict[str, Any]] | None = None
    apply_lock: threading.Lock = field(default_factory=threading.Lock)
    demo_mode: bool = False

    def list_payload(self) -> dict[str, Any]:
        return sync_store.list_subscriptions_payload(
            store_file=self.store_file,
            raw_dir=self.raw_dir,
            interface_override=self.interface_override,
            iface_detector=self.iface_detector,
            apply_lock=self.apply_lock,
            demo_mode=self.demo_mode,
        )

    def create(self, payload: dict[str, Any]) -> dict[str, Any]:
        return sync_store.create_subscription(payload, path=self.store_file)

    def update(self, sub_id: str, payload: dict[str, Any]) -> dict[str, Any]:
        return sync_store.update_subscription(sub_id, payload, path=self.store_file)

    def delete(self, sub_id: str) -> dict[str, Any]:
        return sync_store.delete_subscription(sub_id, path=self.store_file)

    def check_one(self, sub_id: str, *, mode: str = "apply", new_url: str | None = None) -> dict[str, Any]:
        return sync_store.check_and_apply_subscription(
            sub_id,
            mode=mode,
            new_url=new_url,
            store_file=self.store_file,
            raw_dir=self.raw_dir,
            backups_dir=self.backups_dir,
            compiler_config=self.compiler_config,
            interface_override=self.interface_override,
            iface_detector=self.iface_detector,
            fetcher=self.fetcher,
            prober=self.prober,
            compiler_runner=self.compiler_runner,
            apply_lock=self.apply_lock,
        )

    def check_all(self, *, mode: str = "apply") -> dict[str, Any]:
        return sync_store.check_all_subscriptions(
            mode=mode,
            store_file=self.store_file,
            raw_dir=self.raw_dir,
            backups_dir=self.backups_dir,
            compiler_config=self.compiler_config,
            interface_override=self.interface_override,
            iface_detector=self.iface_detector,
            fetcher=self.fetcher,
            prober=self.prober,
            compiler_runner=self.compiler_runner,
            apply_lock=self.apply_lock,
        )


_DEMO_PRIMARY_OLD_YAML = """proxies:
  - name: "Expire: 2027-06-30"
    type: ss
    server: banner.example.invalid
    port: 443
    cipher: aes-128-gcm
    password: demo
  - name: "HK-BGP-01"
    type: vless
    server: hk01.example.invalid
    port: 443
    uuid: 11111111-1111-1111-1111-111111111111
    servername: sni-hk01.example.invalid
    network: tcp
  - name: "SG-IEPL-01"
    type: trojan
    server: sg01.example.invalid
    port: 443
    password: demo-password-1
  - name: "US-West-Legacy"
    type: trojan
    server: us01.example.invalid
    port: 443
    password: demo-password-old
"""

_DEMO_PRIMARY_NEW_YAML = """proxies:
  - name: "Expire: 2027-06-30"
    type: ss
    server: banner.example.invalid
    port: 443
    cipher: aes-128-gcm
    password: demo
  - name: "HK-BGP-01"
    type: vless
    server: hk01.example.invalid
    port: 8443
    uuid: 11111111-1111-1111-1111-111111111111
    servername: sni-hk01.example.invalid
    network: tcp
  - name: "SG-IEPL-01"
    type: trojan
    server: sg01.example.invalid
    port: 443
    password: demo-password-1
  - name: "JP-BGP-02"
    type: vless
    server: jp02.example.invalid
    port: 443
    uuid: 22222222-2222-2222-2222-222222222222
    servername: sni-jp02.example.invalid
    network: tcp
"""

_DEMO_BACKUP_YAML = """proxies:
  - name: "Remaining Traffic: 185 GB"
    type: ss
    server: banner.example.invalid
    port: 443
    cipher: aes-128-gcm
    password: demo
  - name: "SG-Backup-01"
    type: trojan
    server: sg-bak.example.invalid
    port: 443
    password: demo-backup-pass
  - name: "JP-Backup-01"
    type: trojan
    server: jp-bak.example.invalid
    port: 443
    password: demo-backup-pass
"""


def build_demo_sync_service(root: Path) -> SyncService:
    """Create a 100% offline mock SyncService seeded with sanitized RFC 5737/.invalid demo data."""
    root.mkdir(parents=True, exist_ok=True)
    store_file = root / "subscriptions.json"
    raw_dir = root / "raw"
    backups_dir = root / "backups"
    raw_dir.mkdir(parents=True, exist_ok=True)
    backups_dir.mkdir(parents=True, exist_ok=True)

    (raw_dir / "upstream-primary.yaml").write_text(_DEMO_PRIMARY_OLD_YAML, encoding="utf-8")
    (raw_dir / "upstream-backup.yaml").write_text(_DEMO_BACKUP_YAML, encoding="utf-8")

    primary = sync_store.create_subscription(
        {
            "id": "upstream-primary",
            "name": "Upstream Primary",
            "role": "base",
            "enabled": True,
            "subscription_url": "https://sub-primary.example.invalid/clash?token=demo-primary",
            "yaml_filename": "upstream-primary.yaml",
            "portal_urls": [{"label": "Demo Portal", "url": "https://portal-primary.example.invalid"}],
        },
        path=store_file,
    )
    backup = sync_store.create_subscription(
        {
            "id": "upstream-backup",
            "name": "Upstream Backup",
            "role": "merge",
            "enabled": True,
            "subscription_url": "https://sub-backup.example.invalid/clash?token=demo-backup",
            "yaml_filename": "upstream-backup.yaml",
            "portal_urls": [{"label": "Backup Portal", "url": "https://portal-backup.example.invalid"}],
        },
        path=store_file,
    )

    # Pre-seed an initial check report on Backup so the UI immediately shows realistic metrics & RTT.
    backup["last_check"] = {
        "checked_at": sync_store.now_str(),
        "subscription_id": "upstream-backup",
        "name": "Upstream Backup",
        "status": "unchanged",
        "mode": "check_only",
        "iface": "demo-en0",
        "resolved_ip": "203.0.113.20",
        "http_code": 200,
        "account": sync_net.parse_subscription_userinfo(
            "upload=21474836480; download=53687091200; total=268435456000; expire=1924905600"
        ),
        "nodes": {"total": 3, "real": 2, "fake": 1},
        "diff": {
            "has_changes": False,
            "added_count": 0,
            "removed_count": 0,
            "changed_count": 0,
            "added_sample": [],
            "removed_sample": [],
            "changed_sample": [],
        },
        "probe": {
            "total": 2,
            "reachable": 2,
            "bind_mode": "demo_mock",
            "samples": [
                {
                    "name": "SG-Backup-01",
                    "server": "sg-bak.example.invalid",
                    "port": 443,
                    "ip": "203.0.113.21",
                    "ok": True,
                    "rtt_ms": 34.2,
                    "bind_mode": "demo_mock",
                    "error": None,
                },
                {
                    "name": "JP-Backup-01",
                    "server": "jp-bak.example.invalid",
                    "port": 443,
                    "ip": "203.0.113.22",
                    "ok": True,
                    "rtt_ms": 48.6,
                    "bind_mode": "demo_mock",
                    "error": None,
                },
            ],
        },
        "is_new_url": False,
        "applied": False,
        "message": "Upstream reachable and unchanged (offline demo mock)",
    }
    sync_store.save_subscriptions([primary, backup], store_file)

    def demo_fetcher(url: str, _ua: str, iface: str) -> dict[str, Any]:
        if "backup" in url:
            return {
                "ok": True,
                "http_code": 200,
                "resolved_ip": "203.0.113.20",
                "userinfo": sync_net.parse_subscription_userinfo(
                    "upload=21474836480; download=53687091200; total=268435456000; expire=1924905600"
                ),
                "body": _DEMO_BACKUP_YAML,
                "iface": iface,
            }
        return {
            "ok": True,
            "http_code": 200,
            "resolved_ip": "198.51.100.10",
            "userinfo": sync_net.parse_subscription_userinfo(
                "upload=32212254720; download=107374182400; total=536870912000; expire=1924905600"
            ),
            "body": _DEMO_PRIMARY_NEW_YAML,
            "iface": iface,
        }

    def demo_prober(real_proxies: list[dict[str, Any]], _iface: str) -> dict[str, Any]:
        samples = []
        for idx, p in enumerate(sync_net.sample_probe_nodes(real_proxies, max_samples=6)):
            samples.append(
                {
                    "name": p["name"],
                    "server": p["server"],
                    "port": p["port"],
                    "ip": f"198.51.100.{30 + idx}",
                    "ok": True,
                    "rtt_ms": round(21.4 + idx * 11.3, 1),
                    "bind_mode": "demo_mock",
                    "error": None,
                }
            )
        return {
            "total": len(samples),
            "reachable": len(samples),
            "bind_mode": "demo_mock",
            "samples": samples,
        }

    def demo_compiler(_cfg_path: Path) -> dict[str, Any]:
        return {
            "ok": True,
            "output_path": str(root / "demo-compiled.yaml"),
            "total_proxies": 5,
            "chain_nodes": 3,
            "output": "offline demo recompile complete: total_proxies=5 chain_nodes=3",
        }

    return SyncService(
        store_file=store_file,
        raw_dir=raw_dir,
        backups_dir=backups_dir,
        compiler_config=root / "demo-compiler.yaml",
        iface_detector=lambda _override: "demo-en0",
        fetcher=demo_fetcher,
        prober=demo_prober,
        compiler_runner=demo_compiler,
        demo_mode=True,
    )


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
    subscriptions_file: Path | None = None,
    raw_dir: Path | None = None,
    compiler_config: Path | None = None,
    sync_service: SyncService | None = None,
):
    effective_sync = sync_service or SyncService(
        store_file=subscriptions_file or sync_store.DEFAULT_STORE_FILE,
        raw_dir=raw_dir or sync_store.DEFAULT_RAW_DIR,
        compiler_config=compiler_config,
        demo_mode=demo_mode,
    )

    class _ForbiddenError(Exception):
        pass

    class _UnsupportedMediaTypeError(Exception):
        pass

    class Handler(BaseHTTPRequestHandler):
        def _send(self, status: int, body: bytes, content_type: str) -> None:
            self.send_response(status)
            self.send_header("Content-Type", content_type)
            self.send_header("Content-Length", str(len(body)))
            self.send_header("Cache-Control", "no-store")
            self.end_headers()
            self.wfile.write(body)

        def _send_json(self, status: int, data: Any) -> None:
            self._send(status, json.dumps(data, ensure_ascii=False).encode("utf-8"), "application/json; charset=utf-8")

        def _validate_mutation_request(self, *, expect_json: bool = True) -> None:
            host = (self.headers.get("Host") or "").strip().lower()
            origin = (self.headers.get("Origin") or "").strip()
            referer = (self.headers.get("Referer") or "").strip()
            if origin:
                if origin.lower() == "null":
                    raise _ForbiddenError("Cross-origin request rejected")
                parsed = urllib.parse.urlparse(origin)
                if parsed.scheme not in ("http", "https") or not host or parsed.netloc.lower() != host:
                    raise _ForbiddenError("Cross-origin request rejected")
            elif referer:
                parsed = urllib.parse.urlparse(referer)
                if parsed.scheme not in ("http", "https") or not host or parsed.netloc.lower() != host:
                    raise _ForbiddenError("Cross-origin request rejected")

            if expect_json:
                ctype = (self.headers.get("Content-Type") or "").strip()
                media_type = ctype.split(";", 1)[0].strip().lower() if ctype else ""
                raw_len = (self.headers.get("Content-Length") or "0").strip()
                try:
                    length = max(0, int(raw_len))
                except ValueError:
                    length = 0
                if media_type and media_type != "application/json":
                    raise _UnsupportedMediaTypeError("Content-Type must be application/json")
                if length > 0 and media_type != "application/json":
                    raise _UnsupportedMediaTypeError("Content-Type must be application/json")

        def _read_json(self) -> dict[str, Any]:
            raw_len = self.headers.get("Content-Length") or "0"
            try:
                length = max(0, int(raw_len))
            except ValueError:
                length = 0
            if length > 2 * 1024 * 1024:
                raise sync_store.ValidationError("Request payload too large")
            raw = self.rfile.read(length) if length else b"{}"
            if not raw:
                return {}
            try:
                parsed = json.loads(raw.decode("utf-8"))
            except (UnicodeDecodeError, json.JSONDecodeError) as exc:
                raise sync_store.ValidationError(f"Invalid JSON payload: {exc}") from exc
            if not isinstance(parsed, dict):
                raise sync_store.ValidationError("Request body must be a JSON object")
            return parsed

        def _handle_api_error(self, exc: Exception) -> None:
            if isinstance(exc, _ForbiddenError):
                self._send_json(403, {"error": str(exc)})
            elif isinstance(exc, _UnsupportedMediaTypeError):
                self._send_json(415, {"error": str(exc)})
            elif isinstance(exc, sync_store.ValidationError):
                self._send_json(400, {"error": str(exc)})
            elif isinstance(exc, sync_store.NotFoundError):
                self._send_json(404, {"error": str(exc)})
            elif isinstance(exc, sync_store.BusyError):
                self._send_json(409, {"error": str(exc), "busy": True})
            else:
                self._send_json(500, {"error": f"dashboard error: {type(exc).__name__}"})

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
                    self._send_json(200, payload)
                elif path == "/api/subscriptions":
                    self._send_json(200, effective_sync.list_payload())
                elif path == "/healthz":
                    self._send(200, b'{"ok":true}', "application/json; charset=utf-8")
                elif path == "/favicon.ico":
                    self._send(204, b"", "image/x-icon")
                else:
                    self._send(404, b"not found", "text/plain; charset=utf-8")
            except Exception as exc:  # noqa: BLE001
                msg = f"dashboard error: {type(exc).__name__}"
                self._send(500, msg.encode("utf-8"), "text/plain; charset=utf-8")

        def do_POST(self) -> None:  # noqa: N802
            path = self.path.split("?", 1)[0]
            try:
                self._validate_mutation_request(expect_json=True)
                body = self._read_json()
                if path == "/api/subscriptions":
                    item = effective_sync.create(body)
                    self._send_json(201, {"subscription": sync_store.sanitize_subscription(item)})
                    return
                if path == "/api/subscriptions/check-all":
                    mode = str(body.get("mode", "apply"))
                    self._send_json(200, effective_sync.check_all(mode=mode))
                    return
                m = re.match(r"^/api/subscriptions/([^/]+)/check$", path)
                if m:
                    sub_id = urllib.parse.unquote(m.group(1))
                    mode = str(body.get("mode", "apply"))
                    new_url = body.get("subscription_url")
                    report = effective_sync.check_one(
                        sub_id,
                        mode=mode,
                        new_url=str(new_url) if new_url is not None else None,
                    )
                    self._send_json(200, report)
                    return
                self._send_json(404, {"error": "not found"})
            except Exception as exc:  # noqa: BLE001
                self._handle_api_error(exc)

        def do_PUT(self) -> None:  # noqa: N802
            path = self.path.split("?", 1)[0]
            try:
                self._validate_mutation_request(expect_json=True)
                m = re.match(r"^/api/subscriptions/([^/]+)$", path)
                if not m:
                    self._send_json(404, {"error": "not found"})
                    return
                sub_id = urllib.parse.unquote(m.group(1))
                body = self._read_json()
                item = effective_sync.update(sub_id, body)
                self._send_json(200, {"subscription": sync_store.sanitize_subscription(item)})
            except Exception as exc:  # noqa: BLE001
                self._handle_api_error(exc)

        def do_PATCH(self) -> None:  # noqa: N802
            self.do_PUT()

        def do_DELETE(self) -> None:  # noqa: N802
            path = self.path.split("?", 1)[0]
            try:
                self._validate_mutation_request(expect_json=False)
                m = re.match(r"^/api/subscriptions/([^/]+)$", path)
                if not m:
                    self._send_json(404, {"error": "not found"})
                    return
                sub_id = urllib.parse.unquote(m.group(1))
                removed = effective_sync.delete(sub_id)
                self._send_json(200, {"deleted": sync_store.sanitize_subscription(removed)})
            except Exception as exc:  # noqa: BLE001
                self._handle_api_error(exc)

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
    subscriptions_file: Path | None = None,
    raw_dir: Path | None = None,
    compiler_config: Path | None = None,
    sync_service: SyncService | None = None,
) -> int:
    """Start the dashboard HTTP server and block until KeyboardInterrupt."""
    handler = make_handler(
        config_path=config_path,
        state_dir=state_dir,
        failover_log_dir=failover_log_dir,
        demo_mode=demo_mode,
        subscriptions_file=subscriptions_file,
        raw_dir=raw_dir,
        compiler_config=compiler_config,
        sync_service=sync_service,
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
