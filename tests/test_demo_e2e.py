"""End-to-end CLI smoke tests for compile --dry-run and demo --once."""
from __future__ import annotations

import json
import os
import subprocess
import sys
import unittest
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parents[1]


class DemoAndCliE2ETests(unittest.TestCase):
    def _env(self) -> dict[str, str]:
        env = dict(os.environ)
        env["PYTHONPATH"] = str(REPO_ROOT / "src")
        return env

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


if __name__ == "__main__":
    unittest.main()
