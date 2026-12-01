"""Recognize failed Homebrew git clones for explicitly requested GitHub taps."""
from __future__ import annotations

import os
import re
import shlex
from pathlib import Path

from . import policy

_TAP = r"[a-z0-9_.-]+/[a-z0-9_.-]+"
_ANSI_COLOR = re.compile(r"\x1b\[[0-9;]*m")
_GIT_ERROR = re.compile(
    r"^Error: Failure while executing; `([^\r\n]+)` exited with 128\. Here's the output:\r?\n(.*)\Z",
    re.MULTILINE | re.DOTALL,
)


def requested_taps(argv: list[str]) -> set[str]:
    if argv[:1] == ["tap"]:
        names = (arg for arg in argv[1:] if not arg.startswith("-"))
        tap = next(names, "").lower()
        return {tap} if re.fullmatch(_TAP, tap) else set()
    if argv[:1] == ["install"]:
        return {
            arg.lower().rsplit("/", 1)[0]
            for arg in argv[1:]
            if re.fullmatch(rf"{_TAP}/[a-z0-9_.+@-]+", arg, re.IGNORECASE)
        }
    return set()


def failed_clone(stderr: str, argv: list[str]) -> tuple[str, bool]:
    """Return (failure_class, clone_destination_exists)."""
    match = _GIT_ERROR.search(_ANSI_COLOR.sub("", stderr))
    if match is None:
        return "other", False
    try:
        command = shlex.split(match[1])
    except ValueError:
        return "other", False
    if command[:1] == ["/usr/bin/env"]:
        command = command[1:]
    if not command or Path(command[0]).name != "git":
        return "other", False
    subcommand, args, _ = policy.split_git_invocation(command[1:])
    if subcommand != "clone" or len(args) < 2:
        return "other", False
    url, destination = args[-2:]
    path = Path(destination)
    if (
        policy.extract_host(url) not in {"github.com", "ssh.github.com"}
        or not path.is_absolute()
        or path.parts[-4:-2] != ("Library", "Taps")
        or not path.name.startswith("homebrew-")
        or f"{path.parent.name}/{path.name.removeprefix('homebrew-')}" not in requested_taps(argv)
    ):
        return "other", False
    return policy.classify_failure(match[2]), os.path.lexists(path)
