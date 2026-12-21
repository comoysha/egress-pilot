"""Probe scheduler loop and self-contained local demo environment."""
from __future__ import annotations

import json
import logging
import logging.handlers
import signal
import socket
import tempfile
import threading
import time
from datetime import datetime, timedelta, timezone
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from typing import Any

from . import checks as checks_mod
from . import dashboard
from . import state as state_mod

log = logging.getLogger("egress_pilot.probe")


def setup_logging(state_dir: Path, verbose: bool = False) -> None:
    state_dir.mkdir(parents=True, exist_ok=True)
    log.setLevel(logging.DEBUG if verbose else logging.INFO)
    log.handlers.clear()

    fmt = logging.Formatter("%(asctime)s %(levelname)s %(message)s")
    stream = logging.StreamHandler()
    stream.setFormatter(fmt)
    log.addHandler(stream)

    fileh = logging.handlers.RotatingFileHandler(
        state_dir / "probe.log", maxBytes=2 * 1024 * 1024, backupCount=3, encoding="utf-8"
    )
    fileh.setFormatter(fmt)
    log.addHandler(fileh)


def print_status(st: state_mod.State) -> None:
    print(f"Status: {st.status}")
    print(f"Since: {st.since}")
    print(f"Rounds: {st.rounds}")
    print(f"Last round: {st.last_round or 'none'}")
    print("Last failed: " + (", ".join(st.last_failed) if st.last_failed else "none"))
    if st.pending_status:
        print(f"Pending: -> {st.pending_status} ({st.pending_count} consecutive)")


def run_probe(
    config_path: Path,
    *,
    mode: str = "loop",
    dry_run: bool = False,
    interval: int | None = None,
    verbose: bool = False,
) -> int:
    """Run declarative probes in once/loop/status/reset mode."""
    cfg = checks_mod.load_probe_config(config_path)
    state_dir = cfg.settings.state_dir
    state_file = state_dir / state_mod.STATE_FILE_NAME

    if mode == "reset":
        if state_file.exists():
            state_file.unlink()
            print(f"Removed {state_file}")
        else:
            print("No state file to reset")
        return 0

    st = state_mod.State.load(state_file)
    if mode == "status":
        print_status(st)
        return 0

    setup_logging(state_dir, verbose=verbose)
    if not cfg.checks:
        log.error("No checks defined in %s", config_path)
        return 2

    effective_interval = interval or cfg.settings.interval_seconds
    log.info(
        "Starting %d probes (interval=%ds, fail>=%d, recover>=%d, alert=%s)",
        len(cfg.checks),
        effective_interval,
        cfg.settings.fail_threshold,
        cfg.settings.recover_threshold,
        ",".join(cfg.alert_keys) or "all",
    )

    if mode == "once" or dry_run:
        state_mod.evaluate_once(
            st,
            cfg.checks,
            fail_threshold=cfg.settings.fail_threshold,
            recover_threshold=cfg.settings.recover_threshold,
            dry_run=dry_run,
            state_path=state_file,
            alert_keys=cfg.alert_keys,
            webhook_url=cfg.settings.webhook_url,
            webhook_type=cfg.settings.webhook_type,
        )
        return 0

    stopping = {"flag": False}

    def _stop(signum: int, _frame: Any) -> None:
        stopping["flag"] = True
        log.info("Received signal %s, shutting down", signum)

    signal.signal(signal.SIGTERM, _stop)
    signal.signal(signal.SIGINT, _stop)

    while not stopping["flag"]:
        try:
            state_mod.evaluate_once(
                st,
                cfg.checks,
                fail_threshold=cfg.settings.fail_threshold,
                recover_threshold=cfg.settings.recover_threshold,
                dry_run=False,
                state_path=state_file,
                alert_keys=cfg.alert_keys,
                webhook_url=cfg.settings.webhook_url,
                webhook_type=cfg.settings.webhook_type,
            )
        except Exception:  # noqa: BLE001
            log.exception("Probe round failed unexpectedly")

        for _ in range(effective_interval):
            if stopping["flag"]:
                break
            time.sleep(1)

    return 0


class _DemoServers:
    """In-process mock HTTP + RFC 1928 SOCKS5 target servers for zero-network demo mode."""

    def __init__(self) -> None:
        self.socks_counter = 0
        self.lock = threading.Lock()
        self._stop = threading.Event()
        self._http_server = self._start_http()
        self._socks_sock = self._start_socks5()

    @property
    def http_port(self) -> int:
        return int(self._http_server.server_address[1])

    @property
    def socks_port(self) -> int:
        return int(self._socks_sock.getsockname()[1])

    def _start_http(self) -> ThreadingHTTPServer:
        class Handler(BaseHTTPRequestHandler):
            def do_GET(self) -> None:  # noqa: N802
                if self.path == "/generate_204":
                    self.send_response(204)
                    self.send_header("Content-Length", "0")
                    self.end_headers()
                    return
                body = b'{"status":"ok","demo":true}'
                self.send_response(200)
                self.send_header("Content-Type", "application/json")
                self.send_header("Content-Length", str(len(body)))
                self.end_headers()
                self.wfile.write(body)

            def log_message(self, fmt: str, *args: Any) -> None:
                pass

        srv = ThreadingHTTPServer(("127.0.0.1", 0), Handler)
        t = threading.Thread(target=srv.serve_forever, daemon=True)
        t.start()
        return srv

    def _start_socks5(self) -> socket.socket:
        srv = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        srv.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        srv.bind(("127.0.0.1", 0))
        srv.listen(16)
        srv.settimeout(0.5)

        def accept_loop() -> None:
            while not self._stop.is_set():
                try:
                    conn, _ = srv.accept()
                except TimeoutError:
                    continue
                except OSError:
                    break
                threading.Thread(target=self._handle_socks_client, args=(conn,), daemon=True).start()

        threading.Thread(target=accept_loop, daemon=True).start()
        return srv

    def _handle_socks_client(self, conn: socket.socket) -> None:
        try:
            conn.settimeout(5.0)
            greeting = conn.recv(64)
            if len(greeting) < 2 or greeting[0] != 5:
                return
            methods = greeting[2 : 2 + greeting[1]]
            if 0x02 in methods:
                conn.sendall(b"\x05\x02")
                auth = conn.recv(256)
                if len(auth) < 2 or auth[0] != 1:
                    return
                conn.sendall(b"\x01\x00")
            else:
                conn.sendall(b"\x05\x00")

            req = conn.recv(256)
            if len(req) < 4 or req[0] != 5 or req[1] != 1:
                return
            conn.sendall(b"\x05\x00\x00\x01\x7f\x00\x00\x01\x00\x50")

            with self.lock:
                self.socks_counter += 1
                flaky = self.socks_counter % 2 == 0
            # Read HTTP request then either reply 200 or drop connection to showcase stage="data"
            conn.recv(1024)
            if flaky:
                return
            body = b"198.51.100.42"
            conn.sendall(
                b"HTTP/1.1 200 OK\r\nContent-Type: text/plain\r\n"
                + f"Content-Length: {len(body)}\r\nConnection: close\r\n\r\n".encode("ascii")
                + body
            )
        except OSError:
            pass
        finally:
            try:
                conn.close()
            except OSError:
                pass

    def close(self) -> None:
        self._stop.set()
        try:
            self._http_server.shutdown()
            self._http_server.server_close()
        except OSError:
            pass
        try:
            self._socks_sock.close()
        except OSError:
            pass


def _seed_demo_workspace(root: Path, http_port: int, socks_port: int) -> tuple[Path, Path, Path]:
    state_dir = root / "state"
    flog_dir = root / "failover-logs"
    state_dir.mkdir(parents=True, exist_ok=True)
    flog_dir.mkdir(parents=True, exist_ok=True)

    cfg_path = root / "targets.demo.yaml"
    cfg_path.write_text(
        f"""settings:
  interval_seconds: 60
  fail_threshold: 3
  recover_threshold: 2
  state_dir: {state_dir}
  failover_log_dir: {flog_dir}
  webhook_type: generic

checks:
  - key: local-proxy
    name: Local Proxy Port
    kind: http
    url: http://127.0.0.1:{http_port}/generate_204
    expect_status: [204]
    timeout: 5
    alert: true
    hint: "Mock local proxy check"

  - key: ai-chain
    name: End-to-End AI Egress
    kind: http
    url: http://127.0.0.1:{http_port}/v1/health
    expect_status: [200]
    timeout: 5
    alert: true
    hint: "Mock end-to-end AI path"

  - key: static-exit
    name: Static Exit Direct Probe
    kind: socks5_http
    host: 127.0.0.1
    port: {socks_port}
    username: demo-user
    password: demo-pass
    url: http://demo.example.invalid/ip
    expect_status: [200]
    timeout: 5
    alert: false
    hint: "Diagnostic-only probe demonstrating false-alarm suppression"

  - key: relay-entry
    name: Backup Relay TCP
    kind: tcp
    host: 127.0.0.1
    port: {http_port}
    timeout: 5
    alert: false
""",
        encoding="utf-8",
    )

    now = state_mod.utc_now()
    rounds_path = state_dir / state_mod.ROUNDS_FILE_NAME
    lines: list[str] = []
    for day_offset in range(13, 0, -1):
        day = now - timedelta(days=day_offset)
        base_ts = day.replace(hour=8, minute=0, second=0, microsecond=0)
        for slot in range(12):
            t = base_ts + timedelta(hours=slot)
            fails: list[str] = []
            stages: dict[str, str] = {}
            ev = ""
            if day_offset == 5 and slot in (4, 5, 6):
                fails = ["ai-chain", "static-exit"]
                stages = {"ai-chain": "data", "static-exit": "data"}
                if slot == 6:
                    ev = "down"
            elif day_offset == 5 and slot in (7, 8):
                if slot == 8:
                    ev = "up"
            elif slot % 3 == 0:
                fails = ["static-exit"]
                stages = {"static-exit": "data"}
            row: dict[str, Any] = {
                "t": t.strftime("%Y-%m-%d %H:%M:%S"),
                "fail": fails,
                "lat": {
                    "local-proxy": 8 + (slot % 5),
                    "ai-chain": 42 + (slot % 18) + (180 if "ai-chain" in fails else 0),
                    "static-exit": 65 + (slot % 25),
                    "relay-entry": 12 + (slot % 4),
                },
            }
            if stages:
                row["stages"] = stages
            if ev:
                row["ev"] = ev
            lines.append(json.dumps(row))
    rounds_path.write_text("\n".join(lines) + "\n", encoding="utf-8")

    # Seed realistic CLI failover telemetry
    tsv_lines = []
    for i in range(42):
        tsv_lines.append(f"2026-12-01T10:00:{i:02d}+08:00\tsuccess\tgit\t1\t0\t100{i}\tdemo{i}")
    tsv_lines.extend([
        "2026-12-01T11:01:02+08:00\tnetwork_failure\tgit\t1\t128\t2001\tdemoretry1",
        "2026-12-01T11:01:03+08:00\tswitch_success\tgit\t1\t0\t2001\tdemoretry1",
        "2026-12-01T11:01:05+08:00\tsuccess\tgit\t2\t0\t2001\tdemoretry1",
        "2026-12-01T12:10:00+08:00\tauth_failure\tgh\t1\t4\t2002\tdemoauth1",
        "2026-12-01T12:20:00+08:00\treplay_skipped\tgit\t1\t128\t2003\tdemowrite1",
    ])
    (flog_dir / "2026-12.tsv").write_text("\n".join(tsv_lines) + "\n", encoding="utf-8")
    return cfg_path, state_dir, flog_dir


def run_demo(*, host: str = "127.0.0.1", port: int = 8793, once: bool = False) -> int:
    """Run an offline local demo with synthetic mock servers and seeded telemetry."""
    import json

    servers = _DemoServers()
    try:
        with tempfile.TemporaryDirectory(prefix="egress-pilot-demo-") as tmp:
            root = Path(tmp)
            cfg_path, state_dir, flog_dir = _seed_demo_workspace(root, servers.http_port, servers.socks_port)
            demo_sync = dashboard.build_demo_sync_service(root / "sync")
            cfg = checks_mod.load_probe_config(cfg_path)
            state_file = state_dir / state_mod.STATE_FILE_NAME
            st = state_mod.State.load(state_file)
            for _ in range(2):
                st = state_mod.evaluate_once(
                    st,
                    cfg.checks,
                    fail_threshold=cfg.settings.fail_threshold,
                    recover_threshold=cfg.settings.recover_threshold,
                    dry_run=False,
                    state_path=state_file,
                    alert_keys=cfg.alert_keys,
                )
            payload = dashboard.build_payload(
                config_path=cfg_path,
                state_dir=state_dir,
                failover_log_dir=flog_dir,
                demo_mode=True,
            )
            subs_payload = demo_sync.list_payload()
            if once:
                print(
                    json.dumps(
                        {
                            "demo": True,
                            "status": payload["status"]["status"],
                            "rounds": payload["status"]["rounds"],
                            "series": [s["key"] for s in payload["series"]],
                            "days": len(payload["days"]),
                            "failover_rows": payload["failover"].get("total_rows", 0),
                            "subscriptions": len(subs_payload.get("subscriptions", [])),
                        },
                        ensure_ascii=False,
                        indent=2,
                    )
                )
                return 0
            return dashboard.serve_dashboard(
                host=host,
                port=port,
                config_path=cfg_path,
                state_dir=state_dir,
                failover_log_dir=flog_dir,
                demo_mode=True,
                sync_service=demo_sync,
            )
    finally:
        servers.close()
