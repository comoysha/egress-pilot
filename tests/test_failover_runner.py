"""End-to-end tests for failover runner, diagnostics sanitization, and PATH shim install/uninstall."""
from __future__ import annotations

import json
import os
import stat
import sys
import tempfile
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "src"))

from egress_pilot.failover import diagnostics, runner  # noqa: E402
from tests.test_failover_controller import _MockController  # noqa: E402


def _make_fake_tool(path: Path, body: str) -> None:
    path.write_text(f"#!{sys.executable}\n{body}\n", encoding="utf-8")
    os.chmod(path, 0o755)


class FailoverRunnerTests(unittest.TestCase):
    def test_read_retry_switches_node_and_recovers_with_sanitized_diagnostics(self) -> None:
        ctrl = _MockController()
        try:
            with tempfile.TemporaryDirectory(prefix="ep-wrap-") as tmp:
                root = Path(tmp)
                real_bin_dir = root / "real"
                real_bin_dir.mkdir()
                marker = root / "calls.txt"
                _make_fake_tool(
                    real_bin_dir / "git",
                    f"""
import sys
from pathlib import Path
args = sys.argv[1:]
if "config" in args or "remote" in args or "symbolic-ref" in args:
    if "--get-regexp" in args and "remote" in args[-1]:
        print("remote.origin.url https://github.com/org/repo.git")
    elif "get-url" in args:
        print("https://github.com/org/repo.git")
    elif "--get" in args:
        print("origin")
    sys.exit(0)
calls = Path({str(marker)!r})
n = len(calls.read_text().splitlines()) if calls.exists() else 0
calls.write_text((calls.read_text() if calls.exists() else "") + "call\\n")
if n == 0:
    sys.stderr.write("fatal: unable to access 'https://secret-user@github.com/org/repo.git/': Failed to connect\\n")
    sys.exit(128)
sys.exit(0)
""",
                )
                log_dir = root / "logs"
                env = {
                    **os.environ,
                    "PATH": str(real_bin_dir),
                    "EGRESS_EXTRA_PATH": "",
                    "EGRESS_CONTROLLER_API": ctrl.api,
                    "EGRESS_CONTROLLER_SECRET": "sec",
                    "EGRESS_PROXY_GROUP": "GitHub",
                    "EGRESS_STATE_DIR": str(root / "state"),
                    "EGRESS_LOG_DIR": str(log_dir),
                    "EGRESS_POST_SWITCH_DELAY": "0",
                }
                rc = runner.wrap_command("git", ["fetch", "origin"], env=env)
                self.assertEqual(rc, 0)
                self.assertEqual(ctrl.now, "node-b")

                diag_files = list((log_dir / "diagnostics").glob("*.json"))
                self.assertEqual(len(diag_files), 2)
                for df in diag_files:
                    mode = stat.S_IMODE(df.stat().st_mode)
                    self.assertEqual(mode, 0o600)
                    raw = df.read_text(encoding="utf-8")
                    self.assertNotIn("secret-user", raw)
                    self.assertNotIn("github.com/org/repo", raw)
                    data = json.loads(raw)
                    self.assertIn(data["classification"], ("network_preconnect", "success"))
        finally:
            ctrl.close()

    def test_write_mid_transfer_rotates_once_without_replay_and_403_stops(self) -> None:
        ctrl = _MockController()
        try:
            with tempfile.TemporaryDirectory(prefix="ep-write-") as tmp:
                root = Path(tmp)
                real_bin_dir = root / "real"
                real_bin_dir.mkdir()
                _make_fake_tool(
                    real_bin_dir / "git",
                    """
import sys
args = sys.argv[1:]
if "config" in args or "remote" in args or "symbolic-ref" in args:
    if "--get-regexp" in args and "remote" in args[-1]:
        print("remote.origin.url https://github.com/org/repo.git")
    elif "get-url" in args:
        print("https://github.com/org/repo.git")
    elif "--get" in args:
        print("origin")
    sys.exit(0)
sys.stderr.write("error: RPC failed; curl 56 Recv failure: Connection reset\\n")
sys.exit(128)
""",
                )
                _make_fake_tool(
                    real_bin_dir / "gh",
                    """
import sys
sys.stderr.write("HTTP 403: Forbidden\\n")
sys.exit(1)
""",
                )
                log_dir = root / "logs"
                env = {
                    **os.environ,
                    "PATH": str(real_bin_dir),
                    "EGRESS_EXTRA_PATH": "",
                    "EGRESS_CONTROLLER_API": ctrl.api,
                    "EGRESS_CONTROLLER_SECRET": "sec",
                    "EGRESS_PROXY_GROUP": "GitHub",
                    "EGRESS_STATE_DIR": str(root / "state"),
                    "EGRESS_LOG_DIR": str(log_dir),
                    "EGRESS_POST_SWITCH_DELAY": "0",
                }
                # push mid-transfer error -> rotates once, exit 128, no replay
                rc_push = runner.wrap_command("git", ["push", "origin", "main"], env=env)
                self.assertEqual(rc_push, 128)
                self.assertEqual(ctrl.now, "node-b")
                summary = diagnostics.summarize_activity(log_dir)
                self.assertEqual(summary["counts"].get("replay_skipped"), 1)

                # gh 403 -> does NOT switch node
                rc_gh = runner.wrap_command("gh", ["pr", "view", "1"], env=env)
                self.assertEqual(rc_gh, 1)
                self.assertEqual(ctrl.now, "node-b")
        finally:
            ctrl.close()

    def test_shim_install_backup_recursion_guard_and_uninstall(self) -> None:
        with tempfile.TemporaryDirectory(prefix="ep-shims-") as tmp:
            root = Path(tmp)
            bin_dir = root / "bin"
            bin_dir.mkdir()
            original_git = bin_dir / "git"
            original_git.write_text("#!/bin/sh\necho original-git\n", encoding="utf-8")
            os.chmod(original_git, 0o755)

            actions = runner.install_shims(bin_dir, executable="/usr/bin/env egress-pilot")
            self.assertTrue(any("backed up existing git" in a for a in actions))
            self.assertIn(runner.WRAPPER_MARKER, (bin_dir / "git").read_text(encoding="utf-8"))

            # real_bin must skip our wrapper marker and never loop
            real_sys = root / "sys"
            real_sys.mkdir()
            _make_fake_tool(real_sys / "git", "print('ok')")
            resolved = runner.real_bin(
                "git",
                env={"PATH": f"{bin_dir}{os.pathsep}{real_sys}", "EGRESS_EXTRA_PATH": ""},
                bin_dir=bin_dir,
            )
            self.assertEqual(resolved, str((real_sys / "git").resolve()))

            undo = runner.install_shims(bin_dir, uninstall=True)
            self.assertTrue(any("restored" in a for a in undo))
            self.assertIn("original-git", (bin_dir / "git").read_text(encoding="utf-8"))
            self.assertFalse((bin_dir / "gh").exists())


if __name__ == "__main__":
    unittest.main()
