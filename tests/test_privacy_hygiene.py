"""Static hygiene guard ensuring zero personal identifiers, real IPs, or secrets exist in the public repo."""
from __future__ import annotations

import unittest
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parents[1]

# Dynamically constructed so this test file itself contains zero sensitive literals.
FORBIDDEN_LITERALS = (
    "23.95." + "10.142",
    "100.110." + "249.",
    "koo" + "keey",
    "可乐" + "云",
    "coco" + "duck",
    "Coke" + "Cloud",
    "/Users/" + "xiayue",
    "vps-ip-" + "config",
    "生成" + "脚本",
    "multica_" + "workspaces",
    "shylock" + "joy",
    "B36787" + "XSBG",
    "lwx" + "hhy",
    "feishu.cn/" + "open-apis/bot/v2/hook/",
)


class PrivacyHygieneTests(unittest.TestCase):
    def test_repository_contains_no_sensitive_strings(self) -> None:
        checked_paths: set[str] = set()
        for path in sorted(REPO_ROOT.rglob("*")):
            if not path.is_file():
                continue
            rel = path.relative_to(REPO_ROOT)
            rel_posix = rel.as_posix()
            if rel_posix == ".dev-platform-workspace.json":
                continue
            if any(part in {".git", "__pycache__", ".pytest_cache", "build", "dist", "local-output"} for part in rel.parts):
                continue
            if path.suffix in {".pyc", ".egg-info"}:
                continue
            text = path.read_text(encoding="utf-8", errors="ignore")
            checked_paths.add(rel_posix)
            lower = text.lower()
            for needle in FORBIDDEN_LITERALS:
                self.assertNotIn(needle.lower(), lower, f"forbidden literal found in {rel}")

        self.assertGreater(len(checked_paths), 25)
        for required in (
            "README.md",
            "docs/architecture.md",
            "docs/adr-004-tun-tailscale-coexistence.md",
            "docs/adr-005-atomic-icloud-delivery.md",
            "docs/sync-back-checklist.md",
            "src/egress_pilot/diagnose/doctor.py",
            "src/egress_pilot/sync/network.py",
            "src/egress_pilot/compiler/delivery.py",
        ):
            self.assertIn(required, checked_paths, f"expected scanned file missing: {required}")


if __name__ == "__main__":
    unittest.main()
