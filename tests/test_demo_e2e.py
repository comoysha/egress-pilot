"""End-to-end CLI and offline demo dashboard smoke tests."""
from __future__ import annotations

import json
import os
import re
import subprocess
import sys
import tempfile
import threading
import unittest
import urllib.error
import urllib.request
from http.server import ThreadingHTTPServer
from pathlib import Path

from egress_pilot.probe import dashboard

REPO_ROOT = Path(__file__).resolve().parents[1]


class DemoAndCliE2ETests(unittest.TestCase):
    def _env(self) -> dict[str, str]:
        env = dict(os.environ)
        env["PYTHONPATH"] = str(REPO_ROOT / "src")
        return env

    def _http_json(self, url: str, *, method: str = "GET", payload: dict | None = None) -> tuple[int, dict]:
        data = json.dumps(payload).encode("utf-8") if payload is not None else None
        headers = {"Content-Type": "application/json"} if data is not None else {}
        req = urllib.request.Request(url, data=data, headers=headers, method=method)
        try:
            with urllib.request.urlopen(req, timeout=5) as resp:
                return resp.status, json.loads(resp.read().decode("utf-8"))
        except urllib.error.HTTPError as exc:
            return exc.code, json.loads(exc.read().decode("utf-8"))

    def test_cli_compile_dry_run_and_demo_once(self) -> None:
        comp = subprocess.run(
            [
                sys.executable,
                "-m",
                "egress_pilot.cli",
                "compile",
                "--config",
                str(REPO_ROOT / "examples" / "compiler.example.yaml"),
                "--dry-run",
            ],
            cwd=str(REPO_ROOT),
            env=self._env(),
            capture_output=True,
            text=True,
            check=False,
        )
        self.assertEqual(comp.returncode, 0, comp.stderr)
        self.assertIn("[dry-run]", comp.stdout)
        self.assertIn("GitHub (select)", comp.stdout)

        demo = subprocess.run(
            [sys.executable, "-m", "egress_pilot.cli", "demo", "--once"],
            cwd=str(REPO_ROOT),
            env=self._env(),
            capture_output=True,
            text=True,
            check=False,
        )
        self.assertEqual(demo.returncode, 0, demo.stderr)
        payload = json.loads(demo.stdout)
        self.assertTrue(payload["demo"])
        self.assertGreaterEqual(payload["rounds"], 2)
        self.assertEqual(payload["days"], 14)
        self.assertGreater(payload["failover_rows"], 0)
        self.assertEqual(payload["subscriptions"], 2)

    def test_demo_dashboard_subscriptions_api_offline(self) -> None:
        with tempfile.TemporaryDirectory(prefix="ep-demo-http-") as tmp:
            root = Path(tmp)
            sync_svc = dashboard.build_demo_sync_service(root / "sync")
            handler = dashboard.make_handler(
                state_dir=root / "state",
                demo_mode=True,
                sync_service=sync_svc,
            )
            server = ThreadingHTTPServer(("127.0.0.1", 0), handler)
            port = int(server.server_address[1])
            thread = threading.Thread(target=server.serve_forever, daemon=True)
            thread.start()
            base = f"http://127.0.0.1:{port}"
            try:
                # 1) HTML page has Subscriptions tab and zero external CDN links
                with urllib.request.urlopen(f"{base}/", timeout=5) as resp:
                    self.assertEqual(resp.status, 200)
                    html = resp.read().decode("utf-8")
                self.assertIn("tabBtnSubs", html)
                self.assertIn("Subscriptions", html)
                self.assertIsNone(re.search(r"<(?:script|link)[^>]+https?://", html, flags=re.IGNORECASE))

                # 2) GET /api/subscriptions returns seeded demo subscriptions
                code, subs = self._http_json(f"{base}/api/subscriptions")
                self.assertEqual(code, 200)
                self.assertTrue(subs["demo"])
                self.assertEqual(subs["interface"], "demo-en0")
                self.assertEqual(len(subs["subscriptions"]), 2)

                # 3) First apply on upstream-primary yields updated + semantic diff + RTT samples
                code, r1 = self._http_json(
                    f"{base}/api/subscriptions/upstream-primary/check",
                    method="POST",
                    payload={"mode": "apply"},
                )
                self.assertEqual(code, 200)
                self.assertEqual(r1["status"], "updated")
                self.assertTrue(r1["applied"])
                self.assertEqual(r1["diff"]["added_count"], 1)
                self.assertEqual(r1["diff"]["removed_count"], 1)
                self.assertEqual(r1["diff"]["changed_count"], 1)
                self.assertGreater(r1["probe"]["reachable"], 0)
                self.assertEqual(r1["probe"]["bind_mode"], "demo_mock")
                self.assertTrue(r1["compile"]["ok"])

                # 4) Second apply yields unchanged
                code, r2 = self._http_json(
                    f"{base}/api/subscriptions/upstream-primary/check",
                    method="POST",
                    payload={"mode": "apply"},
                )
                self.assertEqual(code, 200)
                self.assertEqual(r2["status"], "unchanged")
                self.assertFalse(r2["applied"])

                # 5) Concurrency lock returns 409 busy
                self.assertTrue(sync_svc.apply_lock.acquire(blocking=False))
                try:
                    code, busy_resp = self._http_json(
                        f"{base}/api/subscriptions/upstream-primary/check",
                        method="POST",
                        payload={"mode": "apply"},
                    )
                    self.assertEqual(code, 409)
                    self.assertTrue(busy_resp.get("busy"))
                finally:
                    sync_svc.apply_lock.release()

                # 6) Batch check-all works offline
                code, batch = self._http_json(
                    f"{base}/api/subscriptions/check-all",
                    method="POST",
                    payload={"mode": "check_only"},
                )
                self.assertEqual(code, 200)
                self.assertEqual(len(batch["results"]), 2)
            finally:
                server.shutdown()
                server.server_close()


if __name__ == "__main__":
    unittest.main()
