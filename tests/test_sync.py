"""Offline unit tests for TUN-bypass subscription sync engine and CLI."""
from __future__ import annotations

import io
import json
import os
import socket
import stat
import subprocess
import sys
import tempfile
import threading
import unittest
from pathlib import Path
from unittest import mock

from egress_pilot import cli
from egress_pilot.sync import (
    BusyError,
    IP_BOUND_IF,
    SO_BINDTODEVICE,
    ValidationError,
    check_all_subscriptions,
    check_and_apply_subscription,
    create_subscription,
    delete_subscription,
    detect_physical_interface,
    diff_real_proxies,
    fetch_subscription,
    filter_real_proxies,
    is_physical_lan_ipv4,
    is_usable_ipv4,
    is_virtual_iface,
    load_subscriptions,
    mask_subscription_url,
    parse_clash_proxies,
    parse_doh_answer,
    parse_subscription_userinfo,
    probe_sampled_nodes,
    resolve_doh,
    resolve_doh_with_meta,
    tcp_probe_bound,
    update_subscription,
)

SAMPLE_YAML_V1 = """
proxies:
  - name: "Expire: 2027-01-01"
    type: ss
    server: info.example.invalid
    port: 443
    cipher: aes-128-gcm
    password: info
  - name: "剩余流量：120 GB"
    type: ss
    server: info.example.invalid
    port: 443
    cipher: aes-128-gcm
    password: info
  - name: "HK-BGP-01"
    type: vless
    server: hk01.example.invalid
    port: 443
    uuid: 11111111-1111-1111-1111-111111111111
    servername: sni-hk01.example.invalid
    network: tcp
    flow: xtls-rprx-vision
  - name: "SG-01"
    type: trojan
    server: sg01.example.invalid
    port: 8443
    password: secret-old
"""

SAMPLE_YAML_V2 = """
proxies:
  - name: "Expire: 2027-01-01"
    type: ss
    server: info.example.invalid
    port: 443
    cipher: aes-128-gcm
    password: info
  - name: "HK-BGP-01"
    type: vless
    server: hk01.example.invalid
    port: 8443
    uuid: 11111111-1111-1111-1111-111111111111
    servername: sni-hk01.example.invalid
    network: tcp
    flow: xtls-rprx-vision
  - name: "JP-01"
    type: trojan
    server: jp01.example.invalid
    port: 443
    password: secret-jp
"""


class SyncNetworkTests(unittest.TestCase):
    def test_virtual_iface_and_ip_filters(self) -> None:
        for iface in ("lo0", "utun4", "awdl0", "bridge0", "llw0", "tun0", "tap0", "docker0", "tailscale0", "wg0"):
            self.assertTrue(is_virtual_iface(iface), iface)
        for iface in ("en0", "en1", "eth0", "enp3s0", "wlan0"):
            self.assertFalse(is_virtual_iface(iface), iface)

        # Fake-ip 198.18.0.0/15 rejected
        self.assertFalse(is_usable_ipv4("198.18.0.1"))
        self.assertFalse(is_usable_ipv4("198.19.255.254"))
        self.assertFalse(is_usable_ipv4("127.0.0.1"))
        self.assertTrue(is_usable_ipv4("198.51.100.10"))

        # Tailscale CGNAT 100.64.0.0/10 rejected for physical LAN NICs
        self.assertFalse(is_physical_lan_ipv4("100.64.0.5"))
        self.assertFalse(is_physical_lan_ipv4("100.100.100.100"))
        self.assertFalse(is_physical_lan_ipv4("198.18.1.2"))
        self.assertTrue(is_physical_lan_ipv4("192.168.1.20"))
        self.assertTrue(is_physical_lan_ipv4("198.51.100.20"))

    def test_detect_physical_interface_macos_skips_utun(self) -> None:
        def fake_runner(cmd: list[str]) -> str:
            if cmd[:2] == ["route", "-n"]:
                return "   route to: default\n  interface: utun4\n"
            if cmd[:2] == ["netstat", "-rn"]:
                return (
                    "Destination        Gateway            Flags        Netif\n"
                    "default            utun4              UCSg         utun4\n"
                    "default            192.168.1.1        UGScg        en0\n"
                )
            return ""

        iface = detect_physical_interface(runner=fake_runner, platform_name="darwin")
        self.assertEqual(iface, "en0")

    def test_detect_physical_interface_macos_ifconfig_fallback_filters_cgnat(self) -> None:
        def fake_runner(cmd: list[str]) -> str:
            if cmd[:2] == ["ifconfig", "-u"]:
                return (
                    "lo0: flags=8049<UP,LOOPBACK,RUNNING,MULTICAST> mtu 16384\n"
                    "\tinet 127.0.0.1 netmask 0xff000000\n"
                    "utun3: flags=8051<UP,POINTOPOINT,RUNNING,MULTICAST> mtu 1280\n"
                    "\tinet 100.64.10.2 --> 100.64.10.2 netmask 0xffffffff\n"
                    "en1: flags=8863<UP,BROADCAST,SMART,RUNNING,SIMPLEX,MULTICAST> mtu 1500\n"
                    "\tinet 100.64.1.9 netmask 0xffc00000\n"
                    "en0: flags=8863<UP,BROADCAST,SMART,RUNNING,SIMPLEX,MULTICAST> mtu 1500\n"
                    "\tinet 192.168.50.12 netmask 0xffffff00\n"
                )
            return ""

        iface = detect_physical_interface(runner=fake_runner, platform_name="darwin")
        self.assertEqual(iface, "en0")

    def test_detect_physical_interface_linux(self) -> None:
        def fake_runner(cmd: list[str]) -> str:
            if cmd == ["ip", "-4", "route", "show", "default"]:
                return "default dev tun0 scope link\ndefault via 192.168.1.1 dev eth0 proto dhcp\n"
            return ""

        iface = detect_physical_interface(runner=fake_runner, platform_name="linux")
        self.assertEqual(iface, "eth0")

    def test_resolve_doh_filters_fake_ip_and_uses_physical_iface(self) -> None:
        self.assertIsNone(parse_doh_answer(json.dumps({"Answer": [{"type": 1, "data": "198.18.0.9"}]})))
        self.assertEqual(
            parse_doh_answer(json.dumps({"Answer": [{"type": 5, "data": "alias.invalid"}, {"type": 1, "data": "198.51.100.77"}]})),
            "198.51.100.77",
        )

        seen_cmds: list[list[str]] = []

        def fake_runner(cmd: list[str], _timeout: float) -> subprocess.CompletedProcess[str]:
            seen_cmds.append(cmd)
            body = json.dumps({"Answer": [{"type": 1, "data": "203.0.113.15"}]})
            return subprocess.CompletedProcess(cmd, 0, stdout=body, stderr="")

        ip = resolve_doh("sub.example.invalid", "en0", runner=fake_runner)
        self.assertEqual(ip, "203.0.113.15")
        self.assertIn("--noproxy", seen_cmds[0])
        self.assertIn("--interface", seen_cmds[0])
        self.assertIn("en0", seen_cmds[0])

    def test_fetch_subscription_follows_redirect_and_parses_userinfo(self) -> None:
        calls: list[list[str]] = []

        def fake_runner(cmd: list[str], _timeout: float) -> subprocess.CompletedProcess[str]:
            calls.append(cmd)
            hdr_path = Path(cmd[cmd.index("-D") + 1])
            body_path = Path(cmd[cmd.index("-o") + 1])
            if len(calls) == 1:
                hdr_path.write_text("HTTP/1.1 302 Found\r\nLocation: https://cdn.example.invalid/sub.yaml\r\n\r\n", encoding="utf-8")
                body_path.write_text("", encoding="utf-8")
                return subprocess.CompletedProcess(cmd, 0, stdout="302", stderr="")
            hdr_path.write_text(
                "HTTP/1.1 200 OK\r\n"
                "subscription-userinfo: upload=1073741824; download=2147483648; total=10737418240; expire=1893456000\r\n\r\n",
                encoding="utf-8",
            )
            body_path.write_text(SAMPLE_YAML_V1, encoding="utf-8")
            return subprocess.CompletedProcess(cmd, 0, stdout="200", stderr="")

        res = fetch_subscription(
            "https://sub.example.invalid/start",
            "clash-verge/v1.7.7",
            "en0",
            doh_resolver=lambda host, _iface: "198.51.100.11" if "sub." in host else "198.51.100.22",
            runner=fake_runner,
        )
        self.assertTrue(res["ok"])
        self.assertEqual(res["resolved_ip"], "198.51.100.22")
        self.assertEqual(res["userinfo"]["total_gb"], 10.0)
        self.assertEqual(res["userinfo"]["remaining_gb"], 7.0)
        self.assertIn("--resolve", calls[1])
        self.assertIn("cdn.example.invalid:443:198.51.100.22", calls[1])

    def test_tcp_probe_bound_macos_and_linux_eperm_fallback(self) -> None:
        class FakeSocket:
            def __init__(self, fail_bind: bool = False) -> None:
                self.fail_bind = fail_bind
                self.sockopts: list[tuple[int, int, bytes]] = []
                self.connected_to: tuple[str, int] | None = None

            def setsockopt(self, level: int, optname: int, value: bytes) -> None:
                if self.fail_bind:
                    raise PermissionError(1, "Operation not permitted")
                self.sockopts.append((level, optname, value))

            def settimeout(self, _timeout: float) -> None:
                pass

            def connect(self, addr: tuple[str, int]) -> None:
                self.connected_to = addr

            def close(self) -> None:
                pass

        # macOS IP_BOUND_IF
        mac_sock = FakeSocket()
        with mock.patch.object(socket, "if_nametoindex", return_value=7, create=True):
            res_mac = tcp_probe_bound("198.51.100.5", 443, "en0", platform_name="darwin", socket_factory=lambda: mac_sock)
        self.assertTrue(res_mac["ok"])
        self.assertEqual(res_mac["bind_mode"], "ip_bound_if")
        self.assertEqual(mac_sock.sockopts[0][1], IP_BOUND_IF)

        # Linux SO_BINDTODEVICE success
        lin_sock = FakeSocket()
        res_lin = tcp_probe_bound("198.51.100.5", 443, "eth0", platform_name="linux", socket_factory=lambda: lin_sock)
        self.assertTrue(res_lin["ok"])
        self.assertEqual(res_lin["bind_mode"], "so_bindtodevice")
        self.assertEqual(lin_sock.sockopts[0][1], SO_BINDTODEVICE)

        # Linux SO_BINDTODEVICE EPERM -> graceful fallback
        eperm_sock = FakeSocket(fail_bind=True)
        res_fb = tcp_probe_bound("198.51.100.5", 443, "eth0", platform_name="linux", socket_factory=lambda: eperm_sock)
        self.assertTrue(res_fb["ok"])
        self.assertEqual(res_fb["bind_mode"], "unbound_fallback")
        self.assertIn("PermissionError", res_fb["bind_warning"])


class SyncDiffTests(unittest.TestCase):
    def test_fake_filter_and_semantic_field_diff(self) -> None:
        old_all, err1 = parse_clash_proxies(SAMPLE_YAML_V1)
        new_all, err2 = parse_clash_proxies(SAMPLE_YAML_V2)
        self.assertIsNone(err1)
        self.assertIsNone(err2)
        assert old_all is not None and new_all is not None

        old_real, old_fake = filter_real_proxies(old_all)
        new_real, new_fake = filter_real_proxies(new_all)
        self.assertEqual(old_fake, 2)
        self.assertEqual(len(old_real), 2)
        self.assertEqual(new_fake, 1)
        self.assertEqual(len(new_real), 2)

        diff = diff_real_proxies(old_real, new_real)
        self.assertTrue(diff["has_changes"])
        self.assertEqual(diff["added_count"], 1)
        self.assertEqual(diff["added_sample"], ["JP-01"])
        self.assertEqual(diff["removed_count"], 1)
        self.assertEqual(diff["removed_sample"], ["SG-01"])
        self.assertEqual(diff["changed_count"], 1)
        self.assertEqual(diff["changed_sample"], [{"name": "HK-BGP-01", "fields": ["port"]}])


class SyncStoreAndCliTests(unittest.TestCase):
    def test_store_permissions_0600_and_four_states(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            store_file = root / "subscriptions.json"
            raw_dir = root / "raw"
            backups_dir = root / "backups"

            item = create_subscription(
                {
                    "id": "primary",
                    "name": "Upstream Primary",
                    "role": "base",
                    "subscription_url": "https://sub.example.invalid/clash",
                    "yaml_filename": "primary.yaml",
                },
                path=store_file,
            )
            self.assertEqual(item["id"], "primary")
            mode = stat.S_IMODE(store_file.stat().st_mode)
            self.assertEqual(mode, 0o600)

            # Cannot delete base subscription
            with self.assertRaises(ValidationError):
                delete_subscription("primary", path=store_file)

            ok_probe = lambda _proxies, _iface: {
                "total": 2,
                "reachable": 2,
                "bind_mode": "ip_bound_if",
                "samples": [{"name": "HK-BGP-01", "server": "hk01.example.invalid", "port": 443, "ip": "198.51.100.1", "ok": True, "rtt_ms": 22.4, "bind_mode": "ip_bound_if", "error": None}],
            }

            # 1) updated (first write)
            r1 = check_and_apply_subscription(
                "primary",
                mode="apply",
                store_file=store_file,
                raw_dir=raw_dir,
                backups_dir=backups_dir,
                iface_detector=lambda _o: "en0",
                fetcher=lambda _u, _ua, _i: {
                    "ok": True,
                    "http_code": 200,
                    "resolved_ip": "198.51.100.10",
                    "userinfo": parse_subscription_userinfo("upload=1; download=1; total=10737418240; expire=1999999999"),
                    "body": SAMPLE_YAML_V1,
                },
                prober=ok_probe,
                now_ts=1700000000.0,
            )
            self.assertEqual(r1["status"], "updated")
            self.assertTrue(r1["applied"])
            self.assertEqual(stat.S_IMODE((raw_dir / "primary.yaml").stat().st_mode), 0o600)

            # 2) unchanged (same nodes)
            r2 = check_and_apply_subscription(
                "primary",
                mode="apply",
                store_file=store_file,
                raw_dir=raw_dir,
                backups_dir=backups_dir,
                iface_detector=lambda _o: "en0",
                fetcher=lambda _u, _ua, _i: {
                    "ok": True,
                    "http_code": 200,
                    "resolved_ip": "198.51.100.10",
                    "userinfo": parse_subscription_userinfo("upload=1; download=1; total=10737418240; expire=1999999999"),
                    "body": SAMPLE_YAML_V1,
                },
                prober=ok_probe,
                now_ts=1700000000.0,
            )
            self.assertEqual(r2["status"], "unchanged")
            self.assertFalse(r2["applied"])

            # 3) suspected_expired (account expired -> circuit broken, local YAML preserved)
            r3 = check_and_apply_subscription(
                "primary",
                mode="apply",
                store_file=store_file,
                raw_dir=raw_dir,
                backups_dir=backups_dir,
                iface_detector=lambda _o: "en0",
                fetcher=lambda _u, _ua, _i: {
                    "ok": True,
                    "http_code": 200,
                    "resolved_ip": "198.51.100.10",
                    "userinfo": parse_subscription_userinfo("upload=1; download=1; total=10737418240; expire=1600000000"),
                    "body": SAMPLE_YAML_V2,
                },
                prober=ok_probe,
                now_ts=1700000000.0,
            )
            self.assertEqual(r3["status"], "suspected_expired")
            self.assertFalse(r3["applied"])
            self.assertIn("SG-01", (raw_dir / "primary.yaml").read_text(encoding="utf-8"))

            # 4) fetch_failed (network error)
            r4 = check_and_apply_subscription(
                "primary",
                mode="apply",
                store_file=store_file,
                raw_dir=raw_dir,
                backups_dir=backups_dir,
                iface_detector=lambda _o: "en0",
                fetcher=lambda _u, _ua, _i: {"ok": False, "http_code": 502, "error": "Unexpected HTTP status 502"},
                prober=ok_probe,
            )
            self.assertEqual(r4["status"], "fetch_failed")
            self.assertFalse(r4["applied"])

            # 5) dry-run (check_only) does not write local file even when changed
            r5 = check_and_apply_subscription(
                "primary",
                mode="check_only",
                store_file=store_file,
                raw_dir=raw_dir,
                backups_dir=backups_dir,
                iface_detector=lambda _o: "en0",
                fetcher=lambda _u, _ua, _i: {
                    "ok": True,
                    "http_code": 200,
                    "resolved_ip": "198.51.100.10",
                    "userinfo": {},
                    "body": SAMPLE_YAML_V2,
                },
                prober=ok_probe,
            )
            self.assertEqual(r5["status"], "updated")
            self.assertFalse(r5["applied"])
            self.assertIn("SG-01", (raw_dir / "primary.yaml").read_text(encoding="utf-8"))

            # 6) update & check_all
            update_subscription("primary", {"name": "Upstream Primary Renamed"}, path=store_file)
            loaded = load_subscriptions(store_file)
            self.assertEqual(loaded[0]["name"], "Upstream Primary Renamed")

            all_res = check_all_subscriptions(
                mode="check_only",
                store_file=store_file,
                raw_dir=raw_dir,
                backups_dir=backups_dir,
                iface_detector=lambda _o: "en0",
                fetcher=lambda _u, _ua, _i: {"ok": True, "http_code": 200, "userinfo": {}, "body": SAMPLE_YAML_V1},
                prober=ok_probe,
            )
            self.assertEqual(len(all_res["results"]), 1)
            self.assertEqual(all_res["results"][0]["status"], "unchanged")

    def test_concurrency_lock_raises_busy_error(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            store_file = Path(tmp) / "subscriptions.json"
            create_subscription(
                {"id": "sub1", "name": "Sub 1", "subscription_url": "https://sub.example.invalid/1"},
                path=store_file,
            )
            lock = threading.Lock()
            self.assertTrue(lock.acquire(blocking=False))
            try:
                with self.assertRaises(BusyError):
                    check_and_apply_subscription(
                        "sub1",
                        mode="apply",
                        store_file=store_file,
                        apply_lock=lock,
                    )
            finally:
                lock.release()

    def test_cli_sync_list_and_check_json(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            store_file = root / "subscriptions.json"
            raw_dir = root / "raw"
            create_subscription(
                {
                    "id": "demo-sub",
                    "name": "Demo Upstream",
                    "role": "base",
                    "subscription_url": "https://sub.example.invalid/clash?token=secret-token-xyz",
                },
                path=store_file,
            )

            # sync list --json must redact raw subscription_url
            with mock.patch("sys.stdout", new_callable=io.StringIO) as out_buf:
                rc = cli.main(["sync", "list", "--store", str(store_file), "--interface", "en0", "--json"])
            self.assertEqual(rc, 0)
            payload = json.loads(out_buf.getvalue())
            self.assertEqual(payload["interface"], "en0")
            self.assertEqual(len(payload["subscriptions"]), 1)
            self.assertNotIn("secret-token-xyz", out_buf.getvalue())
            self.assertTrue(payload["subscriptions"][0]["has_subscription_url"])

            # sync check --id demo-sub --dry-run --json with mocked fetcher/prober
            fake_report = {
                "checked_at": "2026-12-21 10:00:00 UTC",
                "subscription_id": "demo-sub",
                "name": "Demo Upstream",
                "status": "updated",
                "mode": "check_only",
                "applied": False,
                "diff": {"has_changes": True, "added_count": 2, "removed_count": 0, "changed_count": 0},
                "probe": {"total": 2, "reachable": 2, "bind_mode": "ip_bound_if", "samples": []},
                "message": "Dry-run check complete",
            }
            with mock.patch("egress_pilot.cli.check_and_apply_subscription", return_value=fake_report) as patched:
                with mock.patch("sys.stdout", new_callable=io.StringIO) as check_out:
                    rc = cli.main(
                        [
                            "sync",
                            "check",
                            "--id",
                            "demo-sub",
                            "--store",
                            str(store_file),
                            "--raw-dir",
                            str(raw_dir),
                            "--dry-run",
                            "--json",
                        ]
                    )
            self.assertEqual(rc, 0)
            patched.assert_called_once()
            self.assertEqual(patched.call_args.kwargs["mode"], "check_only")
            parsed = json.loads(check_out.getvalue())
            self.assertEqual(parsed["status"], "updated")
            self.assertFalse(parsed["applied"])

    def test_probe_sampled_nodes_records_bind_mode(self) -> None:
        proxies, _ = parse_clash_proxies(SAMPLE_YAML_V1)
        assert proxies is not None
        real, _ = filter_real_proxies(proxies)
        res = probe_sampled_nodes(
            real,
            "eth0",
            doh_resolver=lambda _host, _iface: "198.51.100.33",
            tcp_prober=lambda _ip, _port, _iface, _t: {
                "ok": True,
                "rtt_ms": 18.5,
                "error": None,
                "bind_mode": "unbound_fallback",
                "bind_warning": "SO_BINDTODEVICE failed (PermissionError)",
            },
        )
        self.assertEqual(res["total"], 2)
        self.assertEqual(res["reachable"], 2)
        self.assertEqual(res["bind_mode"], "unbound_fallback")
        self.assertEqual(res["samples"][0]["rtt_ms"], 18.5)

    def test_resolve_doh_and_fetch_linux_eperm_curl_fallback(self) -> None:
        seen_cmds: list[list[str]] = []

        def fake_runner(cmd: list[str], _timeout: float) -> subprocess.CompletedProcess[str]:
            seen_cmds.append(cmd)
            if "--interface" in cmd:
                return subprocess.CompletedProcess(
                    cmd,
                    45,
                    stdout="",
                    stderr="curl: (45) Couldn't bind to interface 'eth0': Operation not permitted",
                )
            if "dns-query" in cmd[-1] or "resolve" in cmd[-1]:
                return subprocess.CompletedProcess(
                    cmd,
                    0,
                    stdout=json.dumps({"Answer": [{"type": 1, "data": "198.51.100.88"}]}),
                    stderr="",
                )
            hdr_path = Path(cmd[cmd.index("-D") + 1])
            body_path = Path(cmd[cmd.index("-o") + 1])
            hdr_path.write_text("HTTP/1.1 200 OK\r\n\r\n", encoding="utf-8")
            body_path.write_text(SAMPLE_YAML_V1, encoding="utf-8")
            return subprocess.CompletedProcess(cmd, 0, stdout="200", stderr="")

        res = fetch_subscription(
            "https://sub.example.invalid/clash",
            "clash-verge/v1.7.7",
            "eth0",
            runner=fake_runner,
        )
        self.assertTrue(res["ok"], res)
        self.assertEqual(res["resolved_ip"], "198.51.100.88")
        self.assertEqual(res["curl_bind_mode"], "unbound_fallback")
        self.assertIn("CAP_NET_RAW", res["curl_bind_warning"])
        # First DoH call tried --interface and failed; retry + fetch ran without --interface but kept --noproxy
        self.assertIn("--interface", seen_cmds[0])
        self.assertNotIn("--interface", seen_cmds[1])
        self.assertIn("--noproxy", seen_cmds[1])
        self.assertNotIn("--interface", seen_cmds[2])
        self.assertIn("--resolve", seen_cmds[2])

        # When all DoH attempts fail, real stderr detail is surfaced instead of swallowed
        def failing_runner(cmd: list[str], _timeout: float) -> subprocess.CompletedProcess[str]:
            return subprocess.CompletedProcess(cmd, 7, stdout="", stderr="curl: (7) Failed to connect to 1.1.1.1")

        ip, meta = resolve_doh_with_meta("sub.example.invalid", "eth0", runner=failing_runner)
        self.assertIsNone(ip)
        self.assertIn("Failed to connect", meta["error"])

    def test_backup_rotation_keeps_latest_n_per_subscription(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            store_file = root / "subscriptions.json"
            raw_dir = root / "raw"
            backups_dir = root / "backups"
            raw_dir.mkdir()
            backups_dir.mkdir()

            create_subscription(
                {
                    "id": "primary",
                    "name": "Primary",
                    "role": "base",
                    "subscription_url": "https://sub.example.invalid/clash?token=keep-me",
                    "yaml_filename": "primary.yaml",
                },
                path=store_file,
            )
            # Seed unrelated sibling backup to verify strict filename stem isolation
            unrelated = backups_dir / "primary-extra-20261201-000000.yaml"
            unrelated.write_text("unrelated", encoding="utf-8")

            ok_probe = lambda _proxies, _iface: {"total": 1, "reachable": 1, "bind_mode": "ip_bound_if", "samples": []}
            for i in range(5):
                yaml_body = SAMPLE_YAML_V1 if i % 2 == 0 else SAMPLE_YAML_V2
                res = check_and_apply_subscription(
                    "primary",
                    mode="force_regenerate",
                    store_file=store_file,
                    raw_dir=raw_dir,
                    backups_dir=backups_dir,
                    max_backups=2,
                    iface_detector=lambda _o: "en0",
                    fetcher=lambda _u, _ua, _i, body=yaml_body: {
                        "ok": True,
                        "http_code": 200,
                        "resolved_ip": "198.51.100.10",
                        "userinfo": {},
                        "body": body,
                    },
                    prober=ok_probe,
                )
                self.assertTrue(res["applied"])

            primary_backups = [p for p in backups_dir.iterdir() if p.name.startswith("primary-20")]
            self.assertEqual(len(primary_backups), 2)
            self.assertTrue(unrelated.exists())

    def test_mask_subscription_url_and_update_preserves_blank_url(self) -> None:
        self.assertEqual(
            mask_subscription_url("https://user:pass@sub.example.invalid:8443/clash?token=secret"),
            "https://sub.example.invalid:8443/***",
        )
        self.assertEqual(mask_subscription_url(""), "")

        with tempfile.TemporaryDirectory() as tmp:
            store_file = Path(tmp) / "subscriptions.json"
            create_subscription(
                {
                    "id": "primary",
                    "name": "Primary",
                    "role": "base",
                    "subscription_url": "https://sub.example.invalid/clash?token=original-secret",
                },
                path=store_file,
            )
            # Blank subscription_url preserves stored secret
            update_subscription("primary", {"name": "Renamed", "subscription_url": ""}, path=store_file)
            loaded = load_subscriptions(store_file)
            self.assertEqual(loaded[0]["name"], "Renamed")
            self.assertEqual(loaded[0]["subscription_url"], "https://sub.example.invalid/clash?token=original-secret")

            # Explicit clear_subscription_url clears it
            update_subscription(
                "primary",
                {"subscription_url": "", "clear_subscription_url": True},
                path=store_file,
            )
            loaded2 = load_subscriptions(store_file)
            self.assertEqual(loaded2[0]["subscription_url"], "")


if __name__ == "__main__":
    unittest.main()
