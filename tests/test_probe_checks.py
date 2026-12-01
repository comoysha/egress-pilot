"""Tests for protocol-level checks (TCP, HTTP, HTTP-proxy, RFC 1928 SOCKS5)."""
from __future__ import annotations

import socket
import sys
import tempfile
import threading
import unittest
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "src"))

from egress_pilot.probe import checks  # noqa: E402


class _MockSocks5Server:
    def __init__(self, *, mode: str = "ok") -> None:
        self.mode = mode
        self.stop = threading.Event()
        self.sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        self.sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        self.sock.bind(("127.0.0.1", 0))
        self.sock.listen(8)
        self.sock.settimeout(0.3)
        self.port = int(self.sock.getsockname()[1])
        threading.Thread(target=self._loop, daemon=True).start()

    def _loop(self) -> None:
        while not self.stop.is_set():
            try:
                conn, _ = self.sock.accept()
            except TimeoutError:
                continue
            except OSError:
                break
            threading.Thread(target=self._handle, args=(conn,), daemon=True).start()

    def _handle(self, conn: socket.socket) -> None:
        try:
            conn.settimeout(3.0)
            greeting = conn.recv(64)
            if not greeting:
                return
            if self.mode == "bad_auth":
                conn.sendall(b"\x05\x02")
                conn.recv(128)
                conn.sendall(b"\x01\x01")
                return
            conn.sendall(b"\x05\x02")
            conn.recv(128)
            conn.sendall(b"\x01\x00")
            conn.recv(256)
            if self.mode == "reject_connect":
                conn.sendall(b"\x05\x05\x00\x01\x00\x00\x00\x00\x00\x00")
                return
            conn.sendall(b"\x05\x00\x00\x01\x7f\x00\x00\x01\x00\x50")
            conn.recv(1024)
            if self.mode == "drop_data":
                return
            body = b"198.51.100.7"
            conn.sendall(
                b"HTTP/1.1 200 OK\r\nContent-Length: "
                + str(len(body)).encode("ascii")
                + b"\r\nConnection: close\r\n\r\n"
                + body
            )
        except OSError:
            pass
        finally:
            conn.close()

    def close(self) -> None:
        self.stop.set()
        self.sock.close()


class ProbeChecksTests(unittest.TestCase):
    def test_tcp_and_http_checks(self) -> None:
        class Handler(BaseHTTPRequestHandler):
            def do_GET(self) -> None:  # noqa: N802
                self.send_response(204)
                self.send_header("Content-Length", "0")
                self.end_headers()

            def log_message(self, fmt, *args) -> None:  # noqa: ANN002
                pass

        srv = ThreadingHTTPServer(("127.0.0.1", 0), Handler)
        port = int(srv.server_address[1])
        threading.Thread(target=srv.serve_forever, daemon=True).start()
        try:
            tcp_res = checks.Check(key="t", name="TCP", kind="tcp", host="127.0.0.1", port=port, timeout=2).run()
            self.assertTrue(tcp_res.ok)

            http_res = checks.Check(
                key="h",
                name="HTTP",
                kind="http",
                url=f"http://127.0.0.1:{port}/generate_204",
                expect_status=(204,),
                timeout=2,
            ).run()
            self.assertTrue(http_res.ok)
            self.assertGreaterEqual(http_res.latency_ms, 0)
        finally:
            srv.shutdown()
            srv.server_close()

    def test_socks5_stage_attribution(self) -> None:
        for mode, expect_ok, expect_stage in (
            ("ok", True, ""),
            ("bad_auth", False, "auth"),
            ("reject_connect", False, "request"),
            ("drop_data", False, "data"),
        ):
            srv = _MockSocks5Server(mode=mode)
            try:
                res = checks.Check(
                    key="s",
                    name="SOCKS5",
                    kind="socks5_http",
                    host="127.0.0.1",
                    port=srv.port,
                    username="u",
                    password="p",
                    url="http://example.invalid/ip",
                    expect_status=(200,),
                    timeout=2.0,
                ).run()
                self.assertEqual(res.ok, expect_ok, mode)
                self.assertEqual(res.stage, expect_stage, mode)
            finally:
                srv.close()

    def test_load_probe_config_resolves_env_placeholders(self) -> None:
        with tempfile.TemporaryDirectory(prefix="ep-cfg-") as tmp:
            p = Path(tmp) / "targets.yaml"
            p.write_text(
                """
settings:
  interval_seconds: 30
  fail_threshold: 4
  state_dir: ./mystate
checks:
  - key: c1
    name: Check One
    kind: socks5_http
    host: 127.0.0.1
    port: 1080
    username: ${MY_USER}
    password: ${MY_PASS}
    url: http://example.invalid/
    alert: false
""",
                encoding="utf-8",
            )
            cfg = checks.load_probe_config(p, env={"MY_USER": "alice", "MY_PASS": "secret123"})
            self.assertEqual(cfg.settings.interval_seconds, 30)
            self.assertEqual(cfg.settings.fail_threshold, 4)
            self.assertEqual(cfg.checks[0].username, "alice")
            self.assertEqual(cfg.checks[0].password, "secret123")
            self.assertEqual(cfg.alert_keys, [])


if __name__ == "__main__":
    unittest.main()
