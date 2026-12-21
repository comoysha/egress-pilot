"""Offline unit tests for compiler base_groups, region_auto_groups, and cross-platform delivery."""
from __future__ import annotations

import copy
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

import yaml
from ruamel.yaml.comments import CommentedMap

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "src"))

from egress_pilot.compiler import delivery, engine  # noqa: E402


def _make_base_profile() -> CommentedMap:
    return CommentedMap({
        "proxies": [
            {"name": "Traffic Remaining: 50GB", "type": "ss", "server": "info.example.invalid", "port": 443},
            {"name": "Expired: 2099-01-01", "type": "ss", "server": "info2.example.invalid", "port": 443},
            {"name": "jp-tokyo-01", "type": "ss", "server": "jp1.example.invalid", "port": 8388},
            {"name": "sg-edge-01", "type": "vmess", "server": "sg1.example.invalid", "port": 443},
            {"name": "us-west-01", "type": "socks5", "server": "us1.example.invalid", "port": 1080},
        ],
        "proxy-groups": [
            {
                "name": "Proxy",
                "type": "select",
                "proxies": ["Auto", "DIRECT", "Traffic Remaining: 50GB", "jp-tokyo-01", "sg-edge-01", "us-west-01"],
            },
            {
                "name": "Auto",
                "type": "url-test",
                "proxies": ["Traffic Remaining: 50GB", "jp-tokyo-01", "sg-edge-01", "us-west-01"],
                "url": "http://old.example.invalid/204",
                "interval": 600,
            },
            {
                "name": "Fallback",
                "type": "fallback",
                "proxies": ["jp-tokyo-01", "sg-edge-01"],
                "url": "http://old.example.invalid/204",
                "interval": 600,
            },
            {
                "name": "Media",
                "type": "select",
                "proxies": ["Expired: 2099-01-01", "jp-tokyo-01"],
            },
            {
                "name": "FakeOnly",
                "type": "select",
                "proxies": ["Traffic Remaining: 50GB", "Expired: 2099-01-01"],
            },
            {
                "name": "AI",
                "type": "select",
                "proxies": ["Auto"],
            },
        ],
        "rules": ["MATCH,Proxy"],
    })


class CompilerBaseGroupsTests(unittest.TestCase):
    def test_base_groups_merge_strip_fake_and_github_inherits_cleaned_members(self) -> None:
        with tempfile.TemporaryDirectory(prefix="ep-groups-") as tmp:
            tmp_dir = Path(tmp)
            upstream_path = tmp_dir / "upstream.yaml"
            upstream_path.write_text(
                yaml.safe_dump({
                    "proxies": [
                        {"name": "Traffic Remaining: 10GB", "type": "ss", "server": "noise.example.invalid", "port": 443},
                        {"name": "jp-osaka-02", "type": "ss", "server": "jp2.example.invalid", "port": 8388},
                        {"name": "us-west-01", "type": "socks5", "server": "us1.example.invalid", "port": 1080},
                    ],
                }),
                encoding="utf-8",
            )

            base = _make_base_profile()
            cfg = {
                "inputs": {
                    "base_name": "test",
                    "base_chain_source_group": "Auto",
                    "merge_airports": [
                        {"name": "extra", "path": str(upstream_path), "include": "all"},
                    ],
                },
                "residential_socks5": {
                    "server": "exit.example.invalid",
                    "port": 1080,
                    "username": "u",
                    "password": "p",
                },
                "chain_node_prefix": "StaticChain|",
                "egress_group": {"name": "Static-Chain", "type": "select"},
                "rewrite_ai_group": {"enabled": True, "group_name": "AI", "ai_type": "select", "point_to_only": "Static-Chain"},
                "base_groups": {
                    "enabled": True,
                    "strip_fake_nodes": True,
                    "strip_fake_all_groups": True,
                    "merge_into_groups": ["Auto", "Proxy"],
                    "group_overrides": {
                        "Auto": {"url": "https://www.gstatic.com/generate_204", "interval": 180, "tolerance": 40},
                        "Fallback": {"url": "https://www.gstatic.com/generate_204", "interval": 240, "tolerance": 50},
                    },
                    "region_auto_groups": {
                        "enabled": True,
                        "insert_into_groups": ["Proxy"],
                        "extra_shortcut_groups": ["AI", "NonExistentGroup"],
                        "groups": [
                            {"name": "JP-Auto", "pattern": r"jp-"},
                            {"name": "SG-Auto", "keywords": ["sg-"]},
                            {"name": "EU-Auto", "pattern": r"eu-"},  # 0 matches -> must be skipped
                        ],
                    },
                },
                "github_group": {
                    "enabled": True,
                    "name": "GitHub",
                    "source_group": "Auto",
                    "type": "select",
                },
            }

            summary = engine.compile_profile(base, cfg, base_dir=tmp_dir)
            self.assertTrue(summary.base_group_changes)

            groups = {g["name"]: g for g in base["proxy-groups"]}

            # Auto merged jp-osaka-02 without duplicates or fake nodes
            self.assertEqual(groups["Auto"]["proxies"], ["jp-tokyo-01", "sg-edge-01", "us-west-01", "jp-osaka-02"])
            self.assertEqual(groups["Auto"]["interval"], 180)
            self.assertEqual(groups["Auto"]["tolerance"], 40)

            # Fallback gets url & interval, NOT tolerance
            self.assertEqual(groups["Fallback"]["interval"], 240)
            self.assertNotIn("tolerance", groups["Fallback"])

            # Region auto groups: JP-Auto & SG-Auto created; EU-Auto skipped (0 matched)
            self.assertIn("JP-Auto", groups)
            self.assertEqual(groups["JP-Auto"]["proxies"], ["jp-tokyo-01", "jp-osaka-02"])
            self.assertIn("SG-Auto", groups)
            self.assertEqual(groups["SG-Auto"]["proxies"], ["sg-edge-01"])
            self.assertNotIn("EU-Auto", groups)

            # Proxy has region shortcuts + existing extra_shortcut_groups inserted right after Auto & DIRECT
            self.assertEqual(
                groups["Proxy"]["proxies"][:5],
                ["Auto", "DIRECT", "JP-Auto", "SG-Auto", "AI"],
            )
            self.assertNotIn("NonExistentGroup", groups["Proxy"]["proxies"])

            # strip_fake_all_groups cleaned Media, but protected FakeOnly from becoming empty
            self.assertEqual(groups["Media"]["proxies"], ["jp-tokyo-01"])
            self.assertEqual(groups["FakeOnly"]["proxies"], ["Traffic Remaining: 50GB", "Expired: 2099-01-01"])

            # github_group ran AFTER base_groups and inherited Auto's cleaned + merged members
            self.assertEqual(groups["GitHub"]["type"], "select")
            self.assertEqual(groups["GitHub"]["proxies"], ["jp-tokyo-01", "sg-edge-01", "us-west-01", "jp-osaka-02"])

    def test_base_groups_disabled_is_strict_noop_and_validation_is_atomic(self) -> None:
        base = _make_base_profile()
        before = copy.deepcopy(base)
        self.assertEqual(engine.apply_base_groups(base, {"base_groups": {"enabled": False}}, ["jp-2"], ["Expired"]), [])
        self.assertEqual(base, before)

        # Invalid group_overrides on a 'select' group raises before mutating base
        bad_cfg = {
            "base_groups": {
                "enabled": True,
                "merge_into_groups": ["Auto"],
                "group_overrides": {"Proxy": {"interval": 100}},
            }
        }
        with self.assertRaises(engine.CompileError):
            engine.apply_base_groups(base, bad_cfg, ["jp-2"], ["Traffic Remaining"])
        self.assertEqual(base, before)


class DeliveryTests(unittest.TestCase):
    def test_missing_copy_to_dir_is_skipped_and_existing_dir_copies_atomically(self) -> None:
        with tempfile.TemporaryDirectory(prefix="ep-deliver-") as tmp:
            tmp_dir = Path(tmp)
            src = tmp_dir / "out" / "profile.yaml"
            src.parent.mkdir(parents=True)
            src.write_text("mode: rule\n", encoding="utf-8")

            existing_dest = tmp_dir / "dest-ok"
            existing_dest.mkdir()
            missing_dest = tmp_dir / "does-not-exist"

            actions = delivery.deliver_output(
                src,
                {"copy_to": [str(missing_dest), str(existing_dest)]},
                no_reload=True,
                platform="linux",
            )
            self.assertTrue(any("skipped missing dir" in a for a in actions))
            self.assertTrue(any("atomic_copy" in a for a in actions))
            self.assertEqual((existing_dest / "profile.yaml").read_text(encoding="utf-8"), "mode: rule\n")

    def test_icloud_path_uses_swift_on_macos_and_degrades_on_linux(self) -> None:
        with tempfile.TemporaryDirectory(prefix="ep-icloud-") as tmp:
            tmp_dir = Path(tmp)
            src = tmp_dir / "profile.yaml"
            src.write_text("mode: rule\n", encoding="utf-8")

            icloud_dir = tmp_dir / "Library" / "Mobile Documents" / delivery.STASH_ICLOUD_CONTAINER
            icloud_dir.mkdir(parents=True)
            dest = icloud_dir / "profile.yaml"

            self.assertTrue(delivery.is_icloud_mobile_docs_path(dest, platform="darwin"))
            self.assertFalse(delivery.is_icloud_mobile_docs_path(dest, platform="linux"))

            # Linux gracefully falls back to atomic_copy
            mode_linux = delivery.copy_output_file(src, dest, platform="linux")
            self.assertEqual(mode_linux, "atomic_copy")
            self.assertEqual(dest.read_text(encoding="utf-8"), "mode: rule\n")

            # macOS invokes /usr/bin/swift NSFileCoordinator
            calls: list[list[str]] = []

            def fake_runner(cmd: list[str], **_kwargs: object) -> subprocess.CompletedProcess[str]:
                calls.append(cmd)
                return subprocess.CompletedProcess(cmd, 0, stdout="", stderr="")

            mode_mac = delivery.copy_output_file(src, dest, platform="darwin", runner=fake_runner)
            self.assertEqual(mode_mac, "NSFileCoordinator")
            self.assertEqual(len(calls), 1)
            self.assertEqual(calls[0][0], "/usr/bin/swift")

    def test_no_reload_skips_reload_hook(self) -> None:
        with tempfile.TemporaryDirectory(prefix="ep-reload-") as tmp:
            tmp_dir = Path(tmp)
            src = tmp_dir / "profile.yaml"
            src.write_text("mode: rule\n", encoding="utf-8")
            calls: list[list[str]] = []

            def fake_runner(cmd: list[str], **_kwargs: object) -> subprocess.CompletedProcess[str]:
                calls.append(cmd)
                return subprocess.CompletedProcess(cmd, 0, stdout="", stderr="")

            actions = delivery.deliver_output(
                src,
                {"reload_command": ["echo", "reload"]},
                no_reload=True,
                platform="linux",
                runner=fake_runner,
            )
            self.assertEqual(calls, [])
            self.assertIn("reload skipped (--no-reload)", actions)


if __name__ == "__main__":
    unittest.main()
