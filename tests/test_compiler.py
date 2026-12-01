"""Unit and integration tests for egress_pilot.compiler."""
from __future__ import annotations

import copy
import sys
import tempfile
import unittest
from pathlib import Path

import yaml
from ruamel.yaml.comments import CommentedMap

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "src"))

from egress_pilot.compiler import engine  # noqa: E402

REPO_ROOT = Path(__file__).resolve().parents[1]


class CompilerTests(unittest.TestCase):
    def test_example_config_compiles_cleanly_and_is_idempotent(self) -> None:
        with tempfile.TemporaryDirectory(prefix="ep-compile-") as tmp:
            tmp_dir = Path(tmp)
            cfg = engine.load_config(REPO_ROOT / "examples" / "compiler.example.yaml")
            base_dir = cfg["_base_dir"]
            base_path = engine.resolve_path(base_dir, cfg["inputs"]["base_airport"])
            out_path = tmp_dir / "compiled.yaml"
            cfg["output"] = {"path": str(out_path), "overwrite": True}

            base = engine.load_yaml_rt(base_path)
            summary1 = engine.compile_profile(base, cfg, base_dir=base_dir)
            engine.dump_yaml_rt(base, out_path, overwrite=True)
            first_bytes = out_path.read_bytes()

            reloaded = engine.load_yaml_rt(out_path)
            summary2 = engine.compile_profile(reloaded, cfg, base_dir=base_dir)
            engine.dump_yaml_rt(reloaded, out_path, overwrite=True)

            self.assertEqual(summary1.chain_nodes, summary2.chain_nodes)
            self.assertEqual(summary1.total_proxies, summary2.total_proxies)
            self.assertEqual(first_bytes, out_path.read_bytes())

            parsed = yaml.safe_load(first_bytes.decode("utf-8"))
            self.assertEqual(parsed["mixed-port"], 7897)
            github_grp = next(g for g in parsed["proxy-groups"] if g["name"] == "GitHub")
            self.assertEqual(github_grp["type"], "select")
            self.assertNotIn("url", github_grp)
            self.assertNotIn("interval", github_grp)
            self.assertTrue(any(str(r).startswith("IP-CIDR,198.51.100.10/32,DIRECT") for r in parsed["rules"]))
            self.assertTrue(any(str(r).startswith("IP-CIDR,203.0.113.0/24,DIRECT") for r in parsed["rules"]))

    def test_direct_ip_rules_ipv4_ipv6_and_dedup(self) -> None:
        base = CommentedMap({"rules": ["IP-CIDR,198.51.100.10/32,DIRECT,no-resolve", "MATCH,Auto"]})
        cfg = {
            "relay_nodes": [
                {"name": "r1", "server": "198.51.100.10"},
                {"name": "r2", "server": "relay.example.invalid"},
                {"name": "r3", "server": "2001:db8::1"},
            ],
            "custom_rules": {"direct_ips": ["192.0.2.5", "203.0.113.0/24"]},
        }
        cidrs = engine.inject_direct_ip_rules(base, cfg)
        self.assertEqual(
            cidrs,
            ["198.51.100.10/32", "2001:db8::1/128", "192.0.2.5/32", "203.0.113.0/24"],
        )
        rules = list(base["rules"])
        self.assertEqual(sum(1 for r in rules if "198.51.100.10/32" in str(r)), 1)
        self.assertEqual(rules[-1], "MATCH,Auto")

    def test_dns_override_drops_flaky_policy_and_is_idempotent(self) -> None:
        base = CommentedMap({
            "dns": {
                "enable": True,
                "nameserver": ["198.51.100.53"],
                "nameserver-policy": {"bad.example.invalid": "https://dns.example.invalid/q"},
            }
        })
        cfg = {
            "dns_override": {
                "enabled": True,
                "drop_nameserver_policy": True,
                "nameserver": ["223.5.5.5", "119.29.29.29"],
                "proxy_server_nameserver": ["223.5.5.5"],
            }
        }
        changes = engine.apply_dns_override(base, cfg)
        self.assertEqual(len(changes), 3)
        self.assertNotIn("nameserver-policy", base["dns"])
        self.assertEqual(engine.apply_dns_override(base, cfg), [])

    def test_maintenance_overrides_rejects_invalid_schema_before_mutation(self) -> None:
        base = CommentedMap({"rules": ["MATCH,DIRECT"]})
        before = copy.deepcopy(base)
        bad_specs = [
            {"enabled": "true"},
            {"hosts": []},
            {"hosts": {" ": "127.0.0.1"}},
            {"dns": {"nameserver-policy": {"x": [123]}}},
            {"prepend_rules": "MATCH,DIRECT"},
            {"find-process-mode": "invalid"},
        ]
        for bad in bad_specs:
            with self.assertRaises(engine.CompileError):
                engine.apply_maintenance_overrides(base, {"maintenance_overrides": {"enabled": True, **bad}})
            self.assertEqual(base, before)

    def test_split_groups_and_dangling_dialer_validation(self) -> None:
        base = CommentedMap({
            "proxies": [
                {"name": "ss-1", "type": "ss", "server": "ss.example.invalid", "port": 8388},
                {"name": "vmess-1", "type": "vmess", "server": "vm.example.invalid", "port": 443},
            ],
            "proxy-groups": [
                {"name": "Auto", "type": "url-test", "proxies": ["ss-1", "vmess-1"]},
                {"name": "AI", "type": "select", "proxies": ["Auto"]},
            ],
            "rules": ["MATCH,Auto"],
        })
        cfg = {
            "inputs": {"base_name": "test", "base_chain_source_group": "Auto"},
            "residential_socks5": {"server": "exit.example.invalid", "port": 1080, "username": "u", "password": "p"},
            "chain_node_prefix": "Chain|",
            "relay_nodes": [{"name": "relay-1", "type": "socks5", "server": "198.51.100.20", "port": 8443}],
            "egress_group": {
                "name": "Static-Chain",
                "type": "fallback",
                "split": {
                    "enabled": True,
                    "groups": [{"name": "Chain-SS", "types": ["ss"]}],
                    "other_group_name": "Chain-Other",
                    "relay_group": {"name": "Relay-Direct", "type": "select"},
                },
            },
            "rewrite_ai_group": {"enabled": True, "group_name": "AI", "ai_type": "select"},
            "github_group": {"enabled": True, "source_group": "Auto", "name": "GitHub", "type": "select"},
        }
        summary = engine.compile_profile(base, cfg)
        self.assertEqual(summary.egress_groups, ["Chain-SS", "Chain-Other", "Relay-Direct"])

        base["proxies"].append({"name": "Chain|ghost", "type": "socks5", "dialer-proxy": "missing"})
        with self.assertRaises(engine.ValidationError):
            engine.validate(base, "Chain|", summary.egress_groups, "AI", summary.egress_groups, [])

    def test_remove_proxy_groups_cascades_refs_and_rules(self) -> None:
        base = CommentedMap({
            "proxies": [{"name": "n1", "type": "socks5"}],
            "proxy-groups": [
                {"name": "DropMe", "type": "select", "proxies": ["n1"]},
                {"name": "Keep", "type": "select", "proxies": ["DropMe", "n1"]},
            ],
            "rules": ["DOMAIN,a.example.invalid,DropMe", "MATCH,Keep"],
        })
        stats = engine.remove_proxy_groups(base, ["DropMe"])
        self.assertEqual(stats, {"groups_removed": 1, "group_refs_removed": 1, "rules_removed": 1})
        self.assertEqual([g["name"] for g in base["proxy-groups"]], ["Keep"])
        self.assertEqual(base["proxy-groups"][0]["proxies"], ["n1"])
        self.assertEqual(base["rules"], ["MATCH,Keep"])


if __name__ == "__main__":
    unittest.main()
