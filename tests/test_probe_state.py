"""Tests for hysteresis state machine, ACK-gated delivery, and dashboard aggregation."""
from __future__ import annotations

import json
import sys
import tempfile
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "src"))

from egress_pilot.probe import checks, dashboard, state  # noqa: E402


class _FakeCheck(checks.Check):
    def __init__(self, key: str, ok: bool, *, stage: str = "", latency: int = 12) -> None:
        super().__init__(key=key, name=key, kind="tcp")
        self._ok = ok
        self._stage = stage
        self._latency = latency

    def run(self) -> checks.CheckResult:
        return checks.CheckResult(
            key=self.key,
            name=self.name,
            ok=self._ok,
            summary="ok" if self._ok else "failed",
            latency_ms=self._latency,
            stage="" if self._ok else self._stage,
        )


class ProbeStateTests(unittest.TestCase):
    def test_hysteresis_silent_filtering_and_ack_gated_transitions(self) -> None:
        with tempfile.TemporaryDirectory(prefix="ep-state-") as tmp:
            sdir = Path(tmp) / "state"
            spath = sdir / state.STATE_FILE_NAME
            st = state.State.load(spath)

            # Silent check failing alone must never move state toward down
            for _ in range(4):
                st = state.evaluate_once(
                    st,
                    [_FakeCheck("ai-chain", True), _FakeCheck("static-exit", False, stage="data")],
                    fail_threshold=2,
                    recover_threshold=2,
                    dry_run=False,
                    state_path=spath,
                    alert_keys=["ai-chain"],
                    webhook_url="https://hook.example.invalid/1",
                    poster=lambda _u, _p: {"_http_status": 200},
                )
            self.assertEqual(st.status, "up")
            self.assertEqual(st.pending_count, 0)

            # Alerting check fails twice, but webhook fails -> state stays "up" so next round retries!
            sent_payloads = []
            st = state.evaluate_once(
                st,
                [_FakeCheck("ai-chain", False, stage="connect"), _FakeCheck("static-exit", True)],
                fail_threshold=2,
                recover_threshold=2,
                dry_run=False,
                state_path=spath,
                alert_keys=["ai-chain"],
                webhook_url="https://hook.example.invalid/1",
                poster=lambda _u, _p: {"_http_status": 500},
            )
            self.assertEqual(st.status, "up")
            self.assertEqual(st.pending_count, 1)

            st = state.evaluate_once(
                st,
                [_FakeCheck("ai-chain", False, stage="connect"), _FakeCheck("static-exit", True)],
                fail_threshold=2,
                recover_threshold=2,
                dry_run=False,
                state_path=spath,
                alert_keys=["ai-chain"],
                webhook_url="https://hook.example.invalid/1",
                poster=lambda _u, _p: {"_http_status": 500},
            )
            self.assertEqual(st.status, "up", "must hold state when webhook delivery is unconfirmed")

            # Now webhook confirms -> transition to down
            def ok_poster(_u: str, p: dict) -> dict:
                sent_payloads.append(p)
                return {"_http_status": 200}

            st = state.evaluate_once(
                st,
                [_FakeCheck("ai-chain", False, stage="connect"), _FakeCheck("static-exit", True)],
                fail_threshold=2,
                recover_threshold=2,
                dry_run=False,
                state_path=spath,
                alert_keys=["ai-chain"],
                webhook_url="https://hook.example.invalid/1",
                poster=ok_poster,
            )
            self.assertEqual(st.status, "down")
            self.assertEqual(len(sent_payloads), 1)

            # Verify health.json bridge was atomically written
            health = json.loads((sdir / state.HEALTH_FILE_NAME).read_text(encoding="utf-8"))
            self.assertEqual(health["status"], "down")
            self.assertFalse(health["checks"]["ai-chain"]["ok"])
            self.assertEqual(health["checks"]["ai-chain"]["stage"], "connect")

            # Aggregate dashboard payload with declarative alert vs silent check config
            cfg_path = Path(tmp) / "targets.yaml"
            cfg_path.write_text(
                f"""settings:
  state_dir: {sdir}
checks:
  - key: ai-chain
    name: AI Chain
    kind: tcp
    host: 127.0.0.1
    port: 1
    alert: true
  - key: static-exit
    name: Static Exit
    kind: tcp
    host: 127.0.0.1
    port: 1
    alert: false
""",
                encoding="utf-8",
            )
            payload = dashboard.build_payload(config_path=cfg_path, state_dir=sdir)
            self.assertEqual(payload["status"]["status"], "down")
            self.assertGreaterEqual(payload["days"][0]["silent_only"], 4)
            self.assertEqual(payload["metrics"]["ai-chain"]["stages"].get("connect"), 3)
            self.assertEqual(payload["events"][-1]["ev"], "down")


if __name__ == "__main__":
    unittest.main()
