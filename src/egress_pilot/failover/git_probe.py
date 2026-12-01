"""Read-only git remote inspection using the real git binary."""
from __future__ import annotations

import subprocess

from .policy import RemoteProbe, split_git_invocation


class RealGitProbe(RemoteProbe):
    """Query git config/remotes safely without triggering aliases or mutations."""

    def __init__(self, real: str, argv: list[str], env: dict[str, str] | None = None):
        _command, _rest, prefix = split_git_invocation(argv)
        self.real = real
        self.prefix = prefix
        self.env = env

    def _run(self, args: list[str]) -> tuple[int, str]:
        command = [
            self.real,
            *self.prefix,
            "-c",
            "alias.config=",
            "-c",
            "alias.remote=",
            "-c",
            "alias.rev-parse=",
            *args,
        ]
        try:
            completed = subprocess.run(
                command,
                capture_output=True,
                text=True,
                env=self.env,
                timeout=10,
            )
        except (OSError, subprocess.TimeoutExpired):
            return 127, ""
        return completed.returncode, completed.stdout

    def _regexp(self, pattern: str) -> list[tuple[str, str]] | None:
        code, out = self._run(["config", "--get-regexp", pattern])
        if code not in (0, 1):
            return None
        rows: list[tuple[str, str]] = []
        for line in out.splitlines():
            if not line.strip():
                continue
            key, _, value = line.partition(" ")
            if key:
                rows.append((key, value))
        return rows

    def remotes(self) -> list[str] | None:
        rows = self._regexp(r"^remote\..*\.url$")
        if rows is None:
            return None
        names: list[str] = []
        for key, _value in rows:
            name = _remote_name(key, ".url")
            if name and name not in names:
                names.append(name)
        return names

    def fetch_url(self, name: str) -> str | None:
        if not _safe_remote_name(name):
            return None
        code, out = self._run(["config", "--get-all", f"remote.{name}.url"])
        if code != 0:
            return None
        values = out.splitlines()
        return values[0].strip() if values and values[0].strip() else None

    def push_url(self, name: str) -> str | None:
        if not _safe_remote_name(name):
            return None
        code, out = self._run(["config", "--get-all", f"remote.{name}.pushurl"])
        if code == 0 and out.strip():
            return out.splitlines()[0].strip()
        return self.fetch_url(name)

    def effective_urls(self, name: str, kind: str) -> list[str] | None:
        if not _safe_remote_name(name):
            return None
        args = ["remote", "get-url"]
        if kind == "push":
            args.extend(["--push", "--all"])
        args.append(name)
        code, out = self._run(args)
        if code != 0:
            return None
        urls = out.splitlines()
        return urls if urls and all(url.strip() for url in urls) else None

    def _branch_name(self) -> str | None:
        code, out = self._run(["symbolic-ref", "--quiet", "--short", "HEAD"])
        branch = out.strip()
        return branch if code == 0 and branch and "\n" not in branch and " " not in branch else None

    def default_push_remote(self) -> str | None:
        branch = self._branch_name()
        keys = ([f"branch.{branch}.pushRemote"] if branch else []) + ["remote.pushDefault"]
        if branch:
            keys.append(f"branch.{branch}.remote")
        for key in keys:
            code, out = self._run(["config", "--get", key])
            if code == 0:
                value = out.strip()
                return value if value and "\n" not in value else None
            if code != 1:
                return None
        remotes = self.remotes()
        return "origin" if remotes and "origin" in remotes else None

    def default_remote(self) -> str | None:
        branch = self._branch_name()
        if branch:
            code, remote = self._run(["config", "--get", f"branch.{branch}.remote"])
            if code == 0 and remote.strip():
                return remote.strip()
        remotes = self.remotes()
        if remotes and "origin" in remotes:
            return "origin"
        if remotes:
            return remotes[0]
        return None

    def instead_of(self, kind: str) -> list[tuple[str, str]]:
        rows = self._regexp(r"^url\.")
        if not rows:
            return []
        rules: list[tuple[str, str]] = []
        for key, value in rows:
            lowered = key.lower()
            if kind == "push" and lowered.endswith(".pushinsteadof"):
                rules.append((key[4 : -len(".pushinsteadof")], value))
            elif (
                kind == "fetch"
                and lowered.endswith(".insteadof")
                and not lowered.endswith(".pushinsteadof")
            ):
                rules.append((key[4 : -len(".insteadof")], value))
        return rules

    def submodule_urls(self) -> list[str] | None:
        rows = self._regexp(r"^submodule\..*\.url$")
        if rows is None:
            return None
        return [value for _key, value in rows if value]


def _remote_name(key: str, suffix: str) -> str | None:
    if not key.startswith("remote.") or not key.endswith(suffix):
        return None
    return key[len("remote.") : -len(suffix)]


def _safe_remote_name(name: str) -> bool:
    if not name or "/" in name or name.startswith("-") or "\n" in name or "\x00" in name:
        return False
    return True
