"""Concurrency-safe Mihomo/Clash/Stash REST Controller client with Selector-only safety guard."""
from __future__ import annotations

import fcntl
import json
import os
import sys
import time
from pathlib import Path
from typing import Mapping
from urllib.parse import quote, urlparse

import requests

from . import policy

LOOPBACK = {"127.0.0.1", "localhost", "::1"}


def state_dir(env: Mapping[str, str] | None = None) -> Path:
    e = os.environ if env is None else env
    configured = (e.get("EGRESS_STATE_DIR") or "").strip()
    path = Path(configured) if configured else Path.home() / ".local" / "state" / "egress-pilot"
    path.mkdir(parents=True, exist_ok=True)
    os.chmod(path, 0o700)
    return path


def validate_api(api: str, env: Mapping[str, str] | None = None) -> str:
    """Enforce HTTP(S), no embedded credentials, and loopback-only unless explicitly allowed."""
    e = os.environ if env is None else env
    parsed = urlparse(api)
    if parsed.scheme not in ("http", "https"):
        raise ValueError("EGRESS_CONTROLLER_API must use http or https")
    if parsed.username or parsed.password:
        raise ValueError("EGRESS_CONTROLLER_API must not contain credentials")
    host = (parsed.hostname or "").lower()
    allow_remote = e.get("EGRESS_CONTROLLER_ALLOW_REMOTE") == "1"
    if host not in LOOPBACK and not allow_remote:
        raise ValueError("Controller API restricted to loopback; set EGRESS_CONTROLLER_ALLOW_REMOTE=1 to override")
    return api.rstrip("/")


def request(
    api: str,
    secret: str,
    method: str,
    path: str,
    body: dict | None = None,
    timeout: float = 8.0,
) -> tuple[int, bytes]:
    """Send direct loopback API request ignoring proxy env vars and blocking redirects."""
    with requests.Session() as session:
        session.trust_env = False
        headers = {"Content-Type": "application/json"}
        if secret:
            headers["Authorization"] = f"Bearer {secret}"
        response = session.request(
            method,
            api + path,
            json=body,
            headers=headers,
            timeout=timeout,
            allow_redirects=False,
        )
        return response.status_code, response.content


def load_cooldown(path: Path) -> dict:
    try:
        return json.loads(path.read_text(encoding="utf-8"))
    except (OSError, ValueError):
        return {}


def load_unhealthy_nodes(env: Mapping[str, str] | None = None) -> set[str]:
    """Read optional unhealthy_nodes list published by probe/state.py health bridge."""
    e = os.environ if env is None else env
    raw_path = (e.get("EGRESS_HEALTH_FILE") or "").strip()
    if not raw_path:
        return set()
    p = Path(raw_path)
    if not p.exists():
        return set()
    try:
        data = json.loads(p.read_text(encoding="utf-8"))
        nodes = data.get("unhealthy_nodes") or []
        return {str(n) for n in nodes if isinstance(n, str) and n.strip()}
    except (OSError, ValueError, AttributeError):
        return set()


def _switch_locked(
    api: str,
    secret: str,
    group: str,
    cooldown_path: Path,
    cooldown: int,
    token: str,
    unhealthy: set[str],
) -> tuple[int, str]:
    previous = load_cooldown(cooldown_path)
    now_ts = time.time()
    if (
        cooldown > 0
        and token
        and previous.get("token")
        and previous.get("token") != token
        and previous.get("group") == group
        and now_ts - float(previous.get("epoch") or 0) < cooldown
    ):
        print(f"egress[{group}]: cooldown active, keeping current node", file=sys.stderr)
        return 0, "cooldown"

    code, raw = request(api, secret, "GET", "/proxies")
    if code != 200:
        print(f"egress[{group}]: failed to list proxies (HTTP {code})", file=sys.stderr)
        return 1, "failed"
    try:
        proxies = json.loads(raw).get("proxies") or {}
    except (ValueError, AttributeError):
        print("egress: invalid controller /proxies JSON response", file=sys.stderr)
        return 1, "failed"
    if group not in proxies:
        print(f"egress: proxy group not found: {group}", file=sys.stderr)
        return 1, "failed"

    info = proxies[group] or {}
    reported_type = info.get("type")
    reason = policy.group_is_switchable(group, "" if reported_type is None else str(reported_type))
    if reason:
        print(reason, file=sys.stderr)
        return 2, "failed"

    current = str(info.get("now") or "")
    usable = policy.usable_nodes(list(info.get("all") or []), group)
    if not usable:
        print(f"egress[{group}]: no usable nodes in group", file=sys.stderr)
        return 1, "failed"
    if len(usable) == 1:
        print(f"egress[{group}]: only one usable node available", file=sys.stderr)
        return 0, "single"

    nxt = policy.select_next_node(usable, current, unhealthy=unhealthy)
    if not nxt or nxt == current:
        print(f"egress[{group}]: no alternative node available", file=sys.stderr)
        return 0, "single"

    encoded = quote(group, safe="")
    code, _body = request(api, secret, "PUT", f"/proxies/{encoded}", {"name": nxt})
    if code not in (200, 204):
        print(f"egress[{group}]: switch failed (HTTP {code})", file=sys.stderr)
        return 1, "failed"

    cooldown_path.write_text(
        json.dumps({"token": token, "epoch": now_ts, "group": group}, ensure_ascii=True),
        encoding="utf-8",
    )
    os.chmod(cooldown_path, 0o600)
    print(f"egress[{group}]: {current} -> {nxt}", file=sys.stderr)
    return 0, "switched"


def perform_switch(env: Mapping[str, str] | None = None) -> tuple[int, str]:
    """Rotate the configured Selector group under an flock + cooldown concurrency guard."""
    e = os.environ if env is None else env
    try:
        api = validate_api(e.get("EGRESS_CONTROLLER_API") or "http://127.0.0.1:9090", env=e)
    except ValueError as exc:
        print(str(exc), file=sys.stderr)
        return 2, "failed"

    secret = e.get("EGRESS_CONTROLLER_SECRET", "")
    group = e.get("EGRESS_PROXY_GROUP", "GitHub")
    if not secret:
        print("Missing EGRESS_CONTROLLER_SECRET", file=sys.stderr)
        return 2, "failed"

    blocked = policy.group_is_switchable(group, "Selector")
    if blocked:
        print(blocked, file=sys.stderr)
        return 2, "failed"

    directory = state_dir(e)
    lock_path = directory / "switch.lock"
    cooldown_path = directory / "cooldown.json"
    cooldown = policy.clamp_int(e.get("EGRESS_SWITCH_COOLDOWN_SEC"), 3, 0, 30)
    token = e.get("EGRESS_SWITCH_TOKEN", "")
    unhealthy = load_unhealthy_nodes(e)

    try:
        with lock_path.open("a+", encoding="utf-8") as lock:
            deadline = time.monotonic() + 5.0
            while True:
                try:
                    fcntl.flock(lock, fcntl.LOCK_EX | fcntl.LOCK_NB)
                    break
                except BlockingIOError:
                    if time.monotonic() >= deadline:
                        print("Timed out waiting for switch lock", file=sys.stderr)
                        return 124, "failed"
                    time.sleep(min(0.05, max(0.0, deadline - time.monotonic())))
            try:
                return _switch_locked(api, secret, group, cooldown_path, cooldown, token, unhealthy)
            finally:
                fcntl.flock(lock, fcntl.LOCK_UN)
    except requests.RequestException as exc:
        # Never print raw exception/URL/headers so secrets cannot leak.
        print(f"Controller request failed ({type(exc).__name__})", file=sys.stderr)
        return 1, "failed"
    except OSError as exc:
        print(f"Switch I/O error: {exc.strerror or exc}", file=sys.stderr)
        return 1, "failed"
