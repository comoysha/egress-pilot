"""Offline unit tests for read-only egress_pilot.diagnose engine, doctor, formatter, and CLI."""
from __future__ import annotations

import json
import os
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path
from unittest import mock

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "src"))

from egress_pilot import cli  # noqa: E402
from egress_pilot.diagnose import doctor, engine, formatter  # noqa: E402

MACOS_CONFLICT_NETSTAT = """
Routing tables

Internet:
Destination        Gateway            Flags               Netif Expire
default            192.168.1.1        UGScg                 en0
100.64/10          192.168.1.1        UGSc                  en0
100.64/10          link#21            UCS                 utun4
198.18/15          link#20            UCS                 utun3
"""

MACOS_CLEAN_NETSTAT = """
Routing tables

Internet:
Destination        Gateway            Flags               Netif Expire
default            192.168.1.1        UGScg                 en0
100.64/10          link#21            UCS                 utun4
100.64.0.1         100.64.0.1         UH                  utun4
"""

LINUX_CONFLICT_IP_ROUTE = """
default via 192.168.1.1 dev eth0 proto dhcp metric 100
100.64.0.0/10 via 192.168.1.1 dev eth0 metric 50
100.64.0.0/10 dev tailscale0 scope link metric 100
192.168.1.0/24 dev eth0 proto kernel scope link src 192.168.1.10
"""

LINUX_CLEAN_IP_ROUTE = """
default via 192.168.1.1 dev eth0 proto dhcp metric 100
100.64.0.0/10 dev tailscale0 scope link
192.168.1.0/24 dev eth0 proto kernel scope link src 192.168.1.10
"""


class DiagnoseEngineTests(unittest.TestCase):
    def test_resolve_proxy_chain_expands_and_guards_against_cycles_and_depth(self) -> None:
        proxies_map = {
            "Proxy": {"type": "Selector", "now": "JP-Auto"},
            "JP-Auto": {"type": "URLTest", "now": "jp-tokyo-01"},
            "jp-tokyo-01": {"type": "Shadowsocks"},
            "LoopA": {"type": "Selector", "now": "LoopB"},
            "LoopB": {"type": "Selector", "now": "LoopA"},
        }
        self.assertEqual(engine.resolve_proxy_chain(proxies_map, "Proxy"), ["Proxy", "JP-Auto", "jp-tokyo-01"])
        self.assertEqual(engine.resolve_proxy_chain(proxies_map, "LoopA"), ["LoopA", "LoopB"])
        self.assertEqual(engine.resolve_proxy_chain(proxies_map, "Proxy", max_depth=2), ["Proxy", "JP-Auto"])

    def test_match_rules_static_compound_dynamic_and_chain_resolution(self) -> None:
        proxies_map = {
            "GitHub": {"type": "Selector", "now": "jp-tokyo-01"},
            "Proxy": {"type": "Selector", "now": "Auto"},
            "Auto": {"type": "URLTest", "now": "sg-edge-01"},
        }
        rules = [
            "PROCESS-NAME,curl,DIRECT",
            "AND,((DOMAIN-SUFFIX,api.example.invalid),(NETWORK,UDP)),DIRECT",
            "GEOIP,CN,DIRECT",
            "DOMAIN-SUFFIX,github.com,GitHub",
            "IP-CIDR,198.51.100.0/24,DIRECT,no-resolve",
            "MATCH,Proxy",
        ]

        res_gh = engine.match_rules(rules, "api.github.com", proxies_map=proxies_map)
        self.assertEqual(res_gh["matched"]["rule"], "DOMAIN-SUFFIX,github.com,GitHub")
        self.assertEqual(res_gh["chain"], ["GitHub", "jp-tokyo-01"])
        self.assertEqual(res_gh["resolved_node"], "jp-tokyo-01")
        self.assertEqual(res_gh["process_rules_skipped"], 1)
        self.assertEqual(len(res_gh["dynamic_rules_passed"]), 1)

        res_cond = engine.match_rules(rules, "sub.api.example.invalid", proxies_map=proxies_map)
        self.assertEqual(len(res_cond["conditional_matches"]), 1)
        self.assertEqual(res_cond["matched"]["type"], "MATCH")
        self.assertEqual(res_cond["chain"], ["Proxy", "Auto", "sg-edge-01"])

        res_ip = engine.match_rules(rules, "198.51.100.42", proxies_map=proxies_map)
        self.assertEqual(res_ip["matched"]["target"], "DIRECT")

    def test_parse_curl_output_skips_connect_tunnel_and_extracts_key_headers(self) -> None:
        raw_stdout = (
            "HTTP/1.1 200 Connection established\r\n\r\n"
            "HTTP/2 403\r\n"
            "server: cloudflare\r\n"
            "cf-ray: 8abc1234-NRT\r\n"
            "cf-mitigated: challenge\r\n"
            "content-type: text/html\r\n"
            "x-ignored: secret\r\n\r\n"
            f"\n{engine.CURL_META_PREFIX}403\t0.412\t0.088\t0.390\t198.51.100.20\thttps://app.example.invalid/\t0"
        )
        parsed = engine.parse_curl_output(raw_stdout, "", 0)
        self.assertTrue(parsed["ok"])
        self.assertEqual(parsed["status_code"], 403)
        self.assertEqual(parsed["time_total_s"], 0.412)
        self.assertEqual(parsed["headers"]["server"], "cloudflare")
        self.assertEqual(parsed["headers"]["cf-mitigated"], "challenge")
        self.assertNotIn("x-ignored", parsed["headers"])

        # Hints distinguish proxy WAF block vs healthy direct
        report = {
            "controller": {"ok": True, "error": None},
            "probes": {
                "proxy": parsed,
                "direct": {"ok": True, "status_code": 200, "remote_ip": "198.18.0.12", "headers": {}},
            },
        }
        hints = engine.generate_hints(report)
        self.assertTrue(any("HTTP 403" in h and "HTTP 200" in h for h in hints))
        self.assertTrue(any("fake-ip" in h for h in hints))

    def test_inspect_recent_logs_filters_fake_ip_noise(self) -> None:
        with tempfile.TemporaryDirectory(prefix="ep-logs-") as tmp:
            logs_dir = Path(tmp)
            (logs_dir / "client.log").write_text(
                "\n".join([
                    "[WARN] unmapped fake IP: 198.18.255.255",
                    "[WARN] unmapped fake IP: 198.18.255.255",
                    "[ERROR] dial api.example.invalid failed: i/o timeout",
                    "[WARN] node=jp-tokyo-01 connection reset by peer",
                ]),
                encoding="utf-8",
            )
            res = engine.inspect_recent_logs(logs_dir, host="api.example.invalid", node="jp-tokyo-01")
            self.assertEqual(res["filtered_noise_count"], 2)
            self.assertEqual(len(res["host_matches"]), 1)
            self.assertEqual(len(res["node_matches"]), 1)

    def test_secret_never_leaks_in_report_text_or_json(self) -> None:
        sentinel_secret = "super-secret-token-do-not-print-98765"
        with mock.patch.object(
            engine,
            "controller_get_json",
            return_value=({"proxies": {"Auto": {"type": "URLTest", "now": "jp-tokyo-01"}}}, None),
        ):
            report = engine.run_diagnosis(
                secret=sentinel_secret,
                controller="http://127.0.0.1:9090",
                doctor=False,
            )
        text_out = formatter.format_text_report(report)
        json_out = formatter.format_json_report(report)
        self.assertNotIn(sentinel_secret, text_out)
        self.assertNotIn(sentinel_secret, json_out)
        self.assertEqual(report["controller"]["secret_source"], "cli")


class DoctorTests(unittest.TestCase):
    def test_macos_route_conflict_and_clean_detection(self) -> None:
        res_conflict = doctor.run_doctor(platform="darwin", route_text=MACOS_CONFLICT_NETSTAT)
        self.assertEqual(res_conflict["status"], "issue_detected")
        self.assertEqual(res_conflict["route_check"]["status"], "conflict")
        self.assertEqual(len(res_conflict["route_check"]["conflicting_routes"]), 1)
        self.assertEqual(res_conflict["route_check"]["conflicting_routes"][0]["interface"], "en0")

        res_clean = doctor.run_doctor(platform="darwin", route_text=MACOS_CLEAN_NETSTAT)
        self.assertEqual(res_clean["status"], "ok")
        self.assertEqual(res_clean["route_check"]["status"], "ok")
        self.assertEqual(len(res_clean["route_check"]["conflicting_routes"]), 0)

    def test_linux_route_conflict_and_clean_detection(self) -> None:
        res_conflict = doctor.run_doctor(platform="linux", route_text=LINUX_CONFLICT_IP_ROUTE)
        self.assertEqual(res_conflict["status"], "issue_detected")
        self.assertEqual(res_conflict["route_check"]["status"], "conflict")
        self.assertEqual(res_conflict["route_check"]["conflicting_routes"][0]["interface"], "eth0")

        res_clean = doctor.run_doctor(platform="linux", route_text=LINUX_CLEAN_IP_ROUTE)
        self.assertEqual(res_clean["status"], "ok")
        self.assertEqual(res_clean["route_check"]["status"], "ok")

    def test_config_tailscale_hygiene_check(self) -> None:
        bad_cfg = {"dns": {"fake-ip-filter": ["localhost"]}, "rules": ["MATCH,Auto"]}
        res_bad = doctor.check_config_tailscale_hygiene(bad_cfg)
        self.assertEqual(res_bad["status"], "warning")
        self.assertFalse(res_bad["has_fake_ip_filter"])
        self.assertFalse(res_bad["has_direct_rule"])
        self.assertEqual(len(res_bad["missing_items"]), 2)

        good_cfg = {
            "dns": {"fake-ip-filter": ["localhost", "controlplane.tailscale.com"]},
            "rules": ["DOMAIN,controlplane.tailscale.com,DIRECT", "MATCH,Auto"],
        }
        res_good = doctor.check_config_tailscale_hygiene(good_cfg)
        self.assertEqual(res_good["status"], "ok")
        self.assertTrue(res_good["has_fake_ip_filter"])
        self.assertTrue(res_good["has_direct_rule"])


class DiagnoseCliTests(unittest.TestCase):
    def test_cli_diagnose_doctor_json_graceful_without_controller(self) -> None:
        env = dict(os.environ)
        env["PYTHONPATH"] = str(Path(__file__).resolve().parents[1] / "src")
        proc = subprocess.run(
            [
                sys.executable,
                "-m",
                "egress_pilot",
                "diagnose",
                "--doctor",
                "--json",
                "--controller",
                "http://127.0.0.1:1",
                "--secret",
                "do-not-expose-me-cli",
                "--timeout",
                "1",
            ],
            capture_output=True,
            text=True,
            env=env,
            timeout=15,
        )
        self.assertEqual(proc.returncode, 0, proc.stderr)
        self.assertNotIn("do-not-expose-me-cli", proc.stdout)
        payload = json.loads(proc.stdout)
        self.assertEqual(payload["schema_version"], "1.0")
        self.assertTrue(payload["read_only"])
        self.assertIn("controller", payload)
        self.assertIn("doctor", payload)
        self.assertIn("route_check", payload["doctor"])
        self.assertIn("config_check", payload["doctor"])
        self.assertFalse(payload["controller"]["ok"])

    def test_parser_registers_diagnose_options(self) -> None:
        parser = cli.build_parser()
        args = parser.parse_args([
            "diagnose",
            "example.invalid",
            "--doctor",
            "--json",
            "--controller",
            "http://127.0.0.1:9099",
            "--proxy",
            "http://127.0.0.1:7899",
            "--secret",
            "tok",
            "--config",
            "examples/base-subscription.example.yaml",
            "--timeout",
            "3",
        ])
        self.assertEqual(args.command, "diagnose")
        self.assertEqual(args.target, "example.invalid")
        self.assertTrue(args.doctor)
        self.assertTrue(args.as_json)
        self.assertEqual(args.timeout, 3.0)


if __name__ == "__main__":
    unittest.main()
