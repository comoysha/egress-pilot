"""Tests for REST controller client: Selector guard, flock concurrency, cooldown, and health bridge."""
from __future__ import annotations

import fcntl
import json
import sys
import tempfile
import threading
import unittest
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "src"))

from egress_pilot.failover import controller  # noqa: E402


class _MockController:
    def __init__(self, *, group: str = "GitHub", group_type: str = "Selector", nodes=None) -> None:
        self.group = group
        self.group_type = group_type
        self.nodes = list(nodes or ["node-a", "node-b", "node-c", "DIRECT"])
        self.now = self.nodes[0]
        self.hits: list[dict] = []
        self.redirect = False
        self.lock = threading.Lock()
        parent = self

        class Handler(BaseHTTPRequestHandler):
            def do_GET(self) -> None:  # noqa: N802
                with parent.lock:
                    parent.hits.append({"method": "GET", "path": self.path})
                    if parent.redirect:
                        self.send_response(302)
                        self.send_header("Location", "/stolen")
                        self.end_headers()
                        return
                    payload = {
                        "proxies": {
                            parent.group: {
                                "name": parent.group,
                                "type": parent.group_type,
                                "now": parent.now,
                                "all": list(parent.nodes),
                            }
                        }
                    }
                raw = json.dumps(payload).encode("utf-8")
                self.send_response(200)
                self.send_header("Content-Type", "application/json")
                self.send_header("Content-Length", str(len(raw)))
                self.end_headers()
                self.wfile.write(raw)

            def do_PUT(self) -> None:  # noqa: N802
                length = int(self.headers.get("Content-Length") or 0)
                body = json.loads(self.rfile.read(length).decode("utf-8"))
                with parent.lock:
                    parent.hits.append({"method": "PUT", "path": self.path, "body": body})
                    parent.now = body["name"]
                self.send_response(204)
                self.end_headers()

            def log_message(self, fmt, *args) -> None:  # noqa: ANN002
                pass

        self.server = ThreadingHTTPServer(("127.0.0.1", 0), Handler)
        self.port = int(self.server.server_address[1])
        threading.Thread(target=self.server.serve_forever, daemon=True).start()

    @property
    def api(self) -> str:
        return f"http://127.0.0.1:{self.port}"

    def close(self) -> None:
        self.server.shutdown()
        self.server.server_close()


class FailoverControllerTests(unittest.TestCase):
    def test_selector_switch_and_health_aware_skip(self) -> None:
        ctrl = _MockController()
        try:
            with tempfile.TemporaryDirectory(prefix="ep-ctrl-") as tmp:
                tdir = Path(tmp)
                health = tdir / "health.json"
                health.write_text(json.dumps({"unhealthy_nodes": ["node-b"]}), encoding="utf-8")
                env = {
                    "EGRESS_CONTROLLER_API": ctrl.api,
                    "EGRESS_CONTROLLER_SECRET": "test-secret",
                    "EGRESS_PROXY_GROUP": "GitHub",
                    "EGRESS_STATE_DIR": str(tdir / "state"),
                    "EGRESS_HEALTH_FILE": str(health),
                    "EGRESS_SWITCH_TOKEN": "tok-1",
                }
                code, kind = controller.perform_switch(env)
                self.assertEqual((code, kind), (0, "switched"))
                self.assertEqual(ctrl.now, "node-c")

                # Cooldown prevents immediate thrash from a different concurrent token
                env2 = {**env, "EGRESS_SWITCH_TOKEN": "tok-2", "EGRESS_SWITCH_COOLDOWN_SEC": "10"}
                code2, kind2 = controller.perform_switch(env2)
                self.assertEqual((code2, kind2), (0, "cooldown"))
                self.assertEqual(ctrl.now, "node-c")
        finally:
            ctrl.close()

    def test_refuses_non_selector_and_redirect_and_remote(self) -> None:
        ctrl = _MockController(group_type="URLTest")
        try:
            with tempfile.TemporaryDirectory(prefix="ep-ctrl-refuse-") as tmp:
                env = {
                    "EGRESS_CONTROLLER_API": ctrl.api,
                    "EGRESS_CONTROLLER_SECRET": "test-secret",
                    "EGRESS_PROXY_GROUP": "GitHub",
                    "EGRESS_STATE_DIR": tmp,
                }
                code, kind = controller.perform_switch(env)
                self.assertEqual((code, kind), (2, "failed"))
                self.assertEqual([h["method"] for h in ctrl.hits], ["GET"])

                ctrl.group_type = "Selector"
                ctrl.redirect = True
                code_r, _ = controller.perform_switch(env)
                self.assertEqual(code_r, 1)

                remote_env = {**env, "EGRESS_CONTROLLER_API": "http://198.51.100.5:9090"}
                code_rem, _ = controller.perform_switch(remote_env)
                self.assertEqual(code_rem, 2)
        finally:
            ctrl.close()

    def test_lock_contention_returns_124_after_deadline(self) -> None:
        with tempfile.TemporaryDirectory(prefix="ep-lock-") as tmp:
            sdir = Path(tmp)
            lock_path = sdir / "switch.lock"
            with lock_path.open("a+", encoding="utf-8") as fh:
                fcntl.flock(fh, fcntl.LOCK_EX | fcntl.LOCK_NB)
                orig_monotonic = controller.time.monotonic
                calls = iter([0.0, 6.0, 6.0])
                controller.time.monotonic = lambda: next(calls, 6.0)
                try:
                    code, kind = controller.perform_switch({
                        "EGRESS_CONTROLLER_API": "http://127.0.0.1:9090",
                        "EGRESS_CONTROLLER_SECRET": "sec",
                        "EGRESS_STATE_DIR": str(sdir),
                    })
                    self.assertEqual((code, kind), (124, "failed"))
                finally:
                    controller.time.monotonic = orig_monotonic
                    fcntl.flock(fh, fcntl.LOCK_UN)


if __name__ == "__main__":
    unittest.main()
