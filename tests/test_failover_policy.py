"""Unit tests for failover target detection, idempotency boundaries, and node selection."""
from __future__ import annotations

import sys
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "src"))

from egress_pilot.failover import brew_tap, policy  # noqa: E402


class _FakeRemoteProbe(policy.RemoteProbe):
    def __init__(self, remotes_map: dict[str, dict[str, str]], default_fetch: str = "origin", default_push: str = "origin") -> None:
        self._map = remotes_map
        self._df = default_fetch
        self._dp = default_push

    def remotes(self) -> list[str] | None:
        return list(self._map.keys())

    def fetch_url(self, name: str) -> str | None:
        return (self._map.get(name) or {}).get("fetch")

    def push_url(self, name: str) -> str | None:
        info = self._map.get(name) or {}
        return info.get("push") or info.get("fetch")

    def default_remote(self) -> str | None:
        return self._df

    def default_push_remote(self) -> str | None:
        return self._dp

    def instead_of(self, kind: str) -> list[tuple[str, str]]:
        return []

    def submodule_urls(self) -> list[str] | None:
        return ["https://github.com/org/sub.git"]


class FailoverPolicyTests(unittest.TestCase):
    def test_host_matching_and_git_decisions(self) -> None:
        self.assertTrue(policy.host_is_github("github.com"))
        self.assertTrue(policy.host_is_github("api.github.com"))
        self.assertFalse(policy.host_is_github("notgithub.com"))
        self.assertFalse(policy.host_is_github("[::1]"))

        probe = _FakeRemoteProbe({"origin": {"fetch": "https://github.com/org/repo.git"}})
        self.assertEqual(policy.decide_git(["status"], probe).action, "passthrough")
        self.assertEqual(policy.decide_git(["fetch", "origin"], probe).mode, "idempotent")
        self.assertEqual(policy.decide_git(["push", "origin", "main"], probe).mode, "preconnect")

        non_gh = _FakeRemoteProbe({"origin": {"fetch": "https://gitlab.example.invalid/org/repo.git"}})
        self.assertEqual(policy.decide_git(["fetch", "origin"], non_gh).action, "passthrough")

    def test_gh_read_vs_implicit_post_and_enterprise_host(self) -> None:
        self.assertEqual(policy.decide_gh(["pr", "view", "1"]).mode, "idempotent")
        self.assertEqual(policy.decide_gh(["api", "repos/o/r"]).mode, "idempotent")
        self.assertEqual(policy.decide_gh(["api", "-ftitle=x", "repos/o/r/issues"]).mode, "preconnect")
        self.assertEqual(policy.decide_gh(["api", "-Fquery=1", "graphql"]).mode, "preconnect")
        self.assertEqual(policy.decide_gh(["pr", "view", "1"], {"GH_HOST": "git.corp.invalid"}).action, "passthrough")

    def test_error_classification_and_idempotency_plan(self) -> None:
        self.assertEqual(policy.classify_failure("HTTP 429 secondary rate limit"), "ratelimit")
        self.assertEqual(policy.classify_failure("Permission denied (publickey)."), "auth")
        self.assertEqual(policy.classify_failure("RPC failed; curl 56 Recv failure"), "network_transfer")
        self.assertEqual(policy.classify_failure("Failed to connect to github.com port 443"), "network_preconnect")

        # Write after connect established -> rotate once, NO automatic replay
        plan = policy.failure_plan(
            mode="preconnect",
            kind="network_transfer",
            attempt=1,
            max_tries=5,
            extra_left=1,
            clone_blocked=False,
        )
        self.assertEqual(plan, {"replay": False, "switch": True, "outcome": "no_replay"})

        # Write preconnect failure -> allow 1 replay when extra_left > 0
        plan_pre = policy.failure_plan(
            mode="preconnect",
            kind="network_preconnect",
            attempt=1,
            max_tries=5,
            extra_left=1,
            clone_blocked=False,
        )
        self.assertEqual(plan_pre, {"replay": True, "switch": True, "outcome": "retry"})

        # Auth/rate-limit -> never switch, never replay
        plan_auth = policy.failure_plan(
            mode="idempotent",
            kind="auth",
            attempt=1,
            max_tries=5,
            extra_left=1,
            clone_blocked=False,
        )
        self.assertEqual(plan_auth, {"replay": False, "switch": False, "outcome": "non_network"})

    def test_selector_guards_and_health_aware_rotation(self) -> None:
        self.assertIsNone(policy.group_is_switchable("GitHub", "Selector"))
        self.assertIsNotNone(policy.group_is_switchable("GitHub", "URLTest"))
        self.assertIsNotNone(policy.group_is_switchable("GLOBAL", "Selector"))

        usable = policy.usable_nodes(["node-a", "Traffic Remaining: 10GB", "DIRECT", "node-b", "node-c"], "GitHub")
        self.assertEqual(usable, ["node-a", "node-b", "node-c"])
        self.assertEqual(policy.select_next_node(usable, "node-a", unhealthy={"node-b"}), "node-c")
        self.assertEqual(policy.select_next_node(usable, "node-a", unhealthy={"node-b", "node-c"}), "node-b")

    def test_brew_tap_recognition(self) -> None:
        self.assertEqual(brew_tap.requested_taps(["install", "org/tap/tool"]), {"org/tap"})
        self.assertEqual(brew_tap.requested_taps(["update"]), set())


if __name__ == "__main__":
    unittest.main()
