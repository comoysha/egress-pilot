"""Cross-platform wrapper runner for git/gh/brew with recursion prevention and shim installation."""
from __future__ import annotations

import datetime
import os
import shlex
import shutil
import subprocess
import sys
import tempfile
import time
import uuid
from pathlib import Path
from typing import Mapping

from . import brew_tap, controller, diagnostics, git_probe, policy

WRAPPER_MARKER = "egress-pilot-wrapper"
SHIM_NAMES = ("git", "gh", "brew")


def _clamp_delay(raw: str | None, default: float = 0.3, high: float = 5.0) -> float:
    if not raw:
        return default
    try:
        val = float(raw)
    except ValueError:
        return default
    if val < 0.0:
        return 0.0
    if val > high:
        return high
    return val


def _has_wrapper_marker(path: Path) -> bool:
    try:
        with path.open("rb") as fh:
            chunk = fh.read(512)
        return WRAPPER_MARKER.encode("ascii") in chunk
    except OSError:
        return False


def real_bin(name: str, env: Mapping[str, str] | None = None, bin_dir: Path | None = None) -> str | None:
    """Locate the real system binary on PATH while skipping egress-pilot shims to prevent recursion."""
    e = os.environ if env is None else env
    extra = e.get("EGRESS_EXTRA_PATH")
    if extra is None:
        extra = "/opt/homebrew/bin:/usr/local/bin:/usr/bin:/bin"
    parts = [p for p in (e.get("PATH") or "").split(os.pathsep) if p]
    if extra:
        parts.extend(p for p in extra.split(os.pathsep) if p)

    owned_resolved: set[Path] = set()
    if bin_dir is not None:
        for candidate_name in SHIM_NAMES:
            p = bin_dir / candidate_name
            if p.exists() or p.is_symlink():
                try:
                    owned_resolved.add(p.resolve())
                except OSError:
                    pass

    for entry in parts:
        cand = Path(entry) / name
        if not cand.is_file() or not os.access(cand, os.X_OK):
            continue
        if _has_wrapper_marker(cand):
            continue
        try:
            resolved = cand.resolve()
        except OSError:
            continue
        if resolved in owned_resolved or _has_wrapper_marker(resolved):
            continue
        return str(resolved)
    return None


def _run_passthrough(real: str, argv: list[str], env: dict[str, str]) -> int:
    completed = subprocess.run([real, *argv], env=env, check=False)
    return completed.returncode


def _run_capturing_stderr(
    real: str,
    argv: list[str],
    env: dict[str, str],
    stderr_path: Path,
    operation_id: str,
    attempt: int,
    log_dir: Path,
) -> int:
    started = time.monotonic()
    wall_started = datetime.datetime.now(datetime.timezone.utc).isoformat()
    try:
        proc = subprocess.Popen([real, *argv], stderr=subprocess.PIPE, env=env)
    except FileNotFoundError:
        print(f"egress-pilot: binary not found: {real}", file=sys.stderr)
        return 127
    except OSError as exc:
        print(f"egress-pilot: failed to invoke {real}: {exc.strerror or exc}", file=sys.stderr)
        return 127

    assert proc.stderr is not None
    try:
        with stderr_path.open("wb") as handle:
            while True:
                chunk = proc.stderr.read1(4096)
                if not chunk:
                    break
                handle.write(chunk)
                handle.flush()
                try:
                    sys.stderr.buffer.write(chunk)
                    sys.stderr.buffer.flush()
                except OSError:
                    pass
    finally:
        try:
            proc.stderr.close()
        except OSError:
            pass
        code = proc.wait()

    code = 128 + (-code) if code < 0 else code
    diagnostics.record_attempt(
        stderr_path,
        code,
        wall_started,
        time.monotonic() - started,
        operation_id=operation_id,
        attempt=attempt,
        log_dir=log_dir,
    )
    return code


def wrap_command(
    tool: str,
    argv: list[str],
    *,
    env: Mapping[str, str] | None = None,
    bin_dir: Path | None = None,
) -> int:
    """Execute git/gh/brew with semantic target matching, idempotency guards, and safe failover."""
    base_env = dict(os.environ if env is None else env)
    if tool not in SHIM_NAMES:
        print(f"egress-pilot: unsupported wrapped tool '{tool}'", file=sys.stderr)
        return 127

    real = real_bin(tool, env=base_env, bin_dir=bin_dir)
    if not real:
        print(f"egress-pilot: real '{tool}' binary not found", file=sys.stderr)
        return 127

    child_env = dict(base_env)
    child_env["EGRESS_PILOT_ACTIVE"] = "1"

    # Guard against nested recursive invocations (e.g. git hooks calling git).
    if base_env.get("EGRESS_PILOT_ACTIVE") == "1":
        return _run_passthrough(real, argv, child_env)

    # Fast path for local-only git commands (status, commit, diff, etc.).
    if tool == "git":
        subcmd, _rest, _prefix = policy.split_git_invocation(argv)
        if subcmd in policy._LOCAL_GIT:  # noqa: SLF001
            return _run_passthrough(real, argv, child_env)
        decision = policy.decide_git(argv, git_probe.RealGitProbe(real, argv, env=child_env))
    elif tool == "gh":
        decision = policy.decide_gh(argv, child_env)
    else:
        decision = (
            policy.retry("brew_tap", "brew_tap")
            if brew_tap.requested_taps(argv)
            else policy.passthrough("not-github-tap")
        )

    if decision.action != "retry" or decision.mode not in {
        "idempotent",
        "preconnect",
        "clone",
        "manual",
        "brew_tap",
    }:
        return _run_passthrough(real, argv, child_env)

    log_dir = diagnostics.default_log_dir(child_env)
    max_tries = policy.clamp_int(child_env.get("EGRESS_MAX_TRIES"), 5, 1, 8)
    post_delay = _clamp_delay(child_env.get("EGRESS_POST_SWITCH_DELAY"), 0.3, 5.0)
    extra_left = policy.clamp_int(child_env.get("EGRESS_NON_IDEMPOTENT_EXTRA_TRIES"), 1, 0, 1)
    operation_id = uuid.uuid4().hex
    if not child_env.get("EGRESS_SWITCH_TOKEN"):
        child_env["EGRESS_SWITCH_TOKEN"] = uuid.uuid4().hex

    attempt = 1
    code = 1
    while attempt <= 8:
        with tempfile.NamedTemporaryFile(prefix="egress-pilot-", delete=False) as tf:
            err_path = Path(tf.name)
        try:
            code = _run_capturing_stderr(
                real, argv, child_env, err_path, operation_id, attempt, log_dir
            )
            if code == 0:
                diagnostics.append_activity("success", tool, attempt, code, log_dir=log_dir, operation_id=operation_id)
                if attempt > 1:
                    print(f"[egress-pilot] {tool}: succeeded on attempt {attempt}", file=sys.stderr)
                return 0

            stderr_text = err_path.read_text(encoding="utf-8", errors="replace")
        finally:
            try:
                err_path.unlink(missing_ok=True)
            except OSError:
                pass

        mode = decision.mode
        clone_blocked = (
            mode == "clone" and decision.dest != "-" and os.path.lexists(decision.dest)
        )
        if mode == "brew_tap":
            mode = "clone"
            kind, clone_blocked = brew_tap.failed_clone(stderr_text, argv)
        else:
            kind = policy.classify_failure(stderr_text)

        plan = policy.failure_plan(
            mode=mode,
            kind=kind,
            attempt=attempt,
            max_tries=max_tries,
            extra_left=extra_left,
            clone_blocked=clone_blocked,
        )

        if plan["outcome"] == "non_network":
            event = {
                "auth": "auth_failure",
                "ratelimit": "ratelimit",
            }.get(kind, "non_network_failure")
            diagnostics.append_activity(event, tool, attempt, code, log_dir=log_dir, operation_id=operation_id)
            print(f"[egress-pilot] {tool}: {kind} failure (exit {code}), not switching node.", file=sys.stderr)
            return code

        diagnostics.append_activity("network_failure", tool, attempt, code, log_dir=log_dir, operation_id=operation_id)

        if plan["switch"]:
            sw_code, sw_kind = controller.perform_switch(env=child_env)
            if sw_code != 0:
                diagnostics.append_activity("switch_failure", tool, attempt, sw_code, log_dir=log_dir, operation_id=operation_id)
                diagnostics.append_activity("switch_failed_stop", tool, attempt, code, log_dir=log_dir, operation_id=operation_id)
                print(
                    f"[egress-pilot] {tool}: node switch failed, stopping without replay (exit {code}).",
                    file=sys.stderr,
                )
                return code
            ev_name = {
                "switched": "switch_success",
                "cooldown": "switch_cooldown",
                "single": "switch_single",
            }.get(sw_kind, "switch_success")
            diagnostics.append_activity(ev_name, tool, attempt, 0, log_dir=log_dir, operation_id=operation_id)

        if not plan["replay"]:
            if plan["outcome"] == "no_replay":
                diagnostics.append_activity("replay_skipped", tool, attempt, code, log_dir=log_dir, operation_id=operation_id)
                print(
                    f"[egress-pilot] {tool}: rotated node, skipping automatic replay for safety (exit {code}).",
                    file=sys.stderr,
                )
            else:
                diagnostics.append_activity("exhausted", tool, attempt, code, log_dir=log_dir, operation_id=operation_id)
                print(f"[egress-pilot] {tool}: exhausted {attempt} attempts (exit {code}).", file=sys.stderr)
            return code

        if mode == "preconnect" and extra_left > 0:
            extra_left -= 1
        if post_delay > 0:
            time.sleep(post_delay)
        attempt += 1

    diagnostics.append_activity("exhausted", tool, attempt, code, log_dir=log_dir, operation_id=operation_id)
    return code


def install_shims(
    bin_dir: Path,
    *,
    executable: str | None = None,
    uninstall: bool = False,
) -> list[str]:
    """Install or cleanly uninstall PATH shims for git, gh, and brew."""
    bin_dir.mkdir(parents=True, exist_ok=True)
    found = executable or shutil.which("egress-pilot")
    ep_cmd = shlex.quote(found) if found else f"{shlex.quote(sys.executable)} -m egress_pilot.cli"
    actions: list[str] = []

    for name in SHIM_NAMES:
        dst = bin_dir / name
        bak = bin_dir / f"{name}.pre-egress-pilot"
        if uninstall:
            if dst.exists() or dst.is_symlink():
                if _has_wrapper_marker(dst):
                    dst.unlink()
                    actions.append(f"removed {dst}")
                else:
                    actions.append(f"kept {dst} (not owned by egress-pilot)")
            if not dst.exists() and not dst.is_symlink() and (bak.exists() or bak.is_symlink()):
                bak.rename(dst)
                actions.append(f"restored {dst} from {bak.name}")
            continue

        if (dst.exists() or dst.is_symlink()) and not _has_wrapper_marker(dst):
            if bak.exists() or bak.is_symlink():
                raise FileExistsError(f"Backup already exists at {bak}; refusing to overwrite {dst}")
            dst.rename(bak)
            actions.append(f"backed up existing {dst.name} -> {bak.name}")

        script = (
            "#!/bin/sh\n"
            f"# {WRAPPER_MARKER}\n"
            f'exec {ep_cmd} wrap {name} "$@"\n'
        )
        dst.write_text(script, encoding="utf-8")
        os.chmod(dst, 0o755)
        actions.append(f"installed shim {dst}")
    return actions
