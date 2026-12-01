"""Tests for ACK-gated webhook notifier and error redaction."""
from __future__ import annotations

import io
import sys
import unittest
from contextlib import redirect_stderr
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "src"))

from egress_pilot.probe import notifier  # noqa: E402


class NotifierTests(unittest.TestCase):
    def test_feishu_requires_code_zero(self) -> None:
        self.assertTrue(
            notifier.send_alert(
                "Down",
                "details",
                level="error",
                webhook_url="https://open.feishu.example.invalid/secret-token",
                webhook_type="feishu",
                poster=lambda _u, _p: {"code": 0},
            )
        )
        self.assertFalse(
            notifier.send_alert(
                "Down",
                "details",
                webhook_url="https://open.feishu.example.invalid/secret-token",
                webhook_type="feishu",
                poster=lambda _u, _p: {"code": 19024, "msg": "keyword"},
            )
        )

    def test_generic_slack_discord_http_2xx_and_redaction(self) -> None:
        for wtype in ("generic", "slack", "discord"):
            self.assertTrue(
                notifier.send_alert(
                    "Up",
                    "recovered",
                    webhook_url="https://hooks.example.invalid/abc",
                    webhook_type=wtype,
                    poster=lambda _u, _p: {"_http_status": 204},
                )
            )

        secret_url = "https://hooks.example.invalid/super-secret-webhook-token-xyz"

        def crashing_poster(url: str, _p: dict) -> dict:
            raise RuntimeError(f"failed posting to {url}")

        buf = io.StringIO()
        with redirect_stderr(buf):
            ok = notifier.send_alert("Down", "body", webhook_url=secret_url, poster=crashing_poster)
        self.assertFalse(ok)
        self.assertNotIn("super-secret-webhook-token-xyz", buf.getvalue())
        self.assertIn("RuntimeError", buf.getvalue())


if __name__ == "__main__":
    unittest.main()
