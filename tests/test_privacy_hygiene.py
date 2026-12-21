"""Static hygiene guard ensuring zero personal identifiers, real IPs, or secrets exist in the public repo."""
from __future__ import annotations

import unittest
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parents[1]

# Dynamically constructed so this test file itself contains zero sensitive literals.
FORBIDDEN_LITERALS = (
    "23.95." + "10.142",
    "koo" + "keey",
    "可乐" + "云",
    "coco" + "duck",
    "Coke" + "Cloud",
    "/Users/" + "xiayue",
    "B36787" + "XSBG",
    "lwx" + "hhy",
    "feishu.cn/" + "open-apis/bot/v2/hook/",
)


class PrivacyHygieneTests(unittest.TestCase):
    def test_repository_contains_no_sensitive_strings(self) -> None:
        checked = 0
        for path in sorted(REPO_ROOT.rglob("*")):
            if not path.is_file():
                continue
            rel = path.relative_to(REPO_ROOT)
            if rel.as_posix() == ".dev-platform-workspace.json":
                continue
            if any(part in {".git", "__pycache__", ".pytest_cache", "build", "dist", "local-output"} for part in rel.parts):
                continue
            if path.suffix in {".pyc", ".egg-info"}:
                continue
            text = path.read_text(encoding="utf-8", errors="ignore")
            checked += 1
            lower = text.lower()
            for needle in FORBIDDEN_LITERALS:
                self.assertNotIn(needle.lower(), lower, f"forbidden literal found in {rel}")
        self.assertGreater(checked, 15)


if __name__ == "__main__":
    unittest.main()
