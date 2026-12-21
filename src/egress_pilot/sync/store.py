"""Local 0600 subscription metadata store, four-state verification engine, and concurrency guard."""
from __future__ import annotations

import datetime as dt
import json
import os
import re
import shutil
import tempfile
import threading
import time
import urllib.parse
import uuid
from pathlib import Path
from typing import Any, Callable

from ..compiler.engine import CompileError, compile_config
from . import diff as diff_mod
from . import network as net_mod

DEFAULT_STORE_FILE = Path.home() / ".config" / "egress-pilot" / "subscriptions.json"
DEFAULT_RAW_DIR = Path.home() / ".config" / "egress-pilot" / "raw-subscriptions"
DEFAULT_BACKUPS_DIR = Path.home() / ".config" / "egress-pilot" / "backups"
DEFAULT_MAX_BACKUPS = 10

_APPLY_LOCK = threading.Lock()
_STORE_LOCK = threading.Lock()


class BusyError(RuntimeError):
    """Raised when another subscription update or recompile is already in progress."""


class NotFoundError(KeyError):
    """Raised when a requested subscription ID does not exist."""


class ValidationError(ValueError):
    """Raised when subscription input or safety constraints fail validation."""


def now_str() -> str:
    return dt.datetime.now(dt.timezone.utc).strftime("%Y-%m-%d %H:%M:%S UTC")


def _timestamp_slug() -> str:
    return dt.datetime.now(dt.timezone.utc).strftime("%Y%m%d-%H%M%S")


def _atomic_write_text(path: Path, content: str, mode: int | None = None) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    fd, tmp_name = tempfile.mkstemp(prefix=f".{path.name}.", suffix=".tmp", dir=str(path.parent))
    tmp_path = Path(tmp_name)
    try:
        with os.fdopen(fd, "w", encoding="utf-8") as fh:
            fh.write(content)
            fh.flush()
            os.fsync(fh.fileno())
        if mode is not None:
            os.chmod(tmp_path, mode)
        os.replace(tmp_path, path)
    except BaseException:
        try:
            tmp_path.unlink(missing_ok=True)
        except OSError:
            pass
        raise


def mask_subscription_url(url: str) -> str:
    """Redact subscription URL path/query tokens and userinfo, keeping only scheme + host."""
    raw = (url or "").strip()
    if not raw:
        return ""
    parsed = urllib.parse.urlparse(raw)
    if parsed.scheme and parsed.hostname:
        host = parsed.hostname
        if ":" in host:
            host = f"[{host}]"
        port_part = f":{parsed.port}" if parsed.port else ""
        return f"{parsed.scheme}://{host}{port_part}/***"
    return "***"


def sanitize_subscription(item: dict[str, Any]) -> dict[str, Any]:
    """Return a copy of a subscription record without exposing the raw subscription_url."""
    clean = dict(item)
    url = str(clean.pop("subscription_url", "") or "").strip()
    clean["has_subscription_url"] = bool(url)
    clean["subscription_url_masked"] = mask_subscription_url(url)
    return clean


def _prune_backups(src: Path, backups_dir: Path, max_backups: int) -> None:
    if max_backups <= 0 or not backups_dir.exists():
        return
    pattern = re.compile(
        rf"^{re.escape(src.stem)}-\d{{8}}-\d{{6}}(?:-\d+)?{re.escape(src.suffix)}$"
    )
    matches = [p for p in backups_dir.iterdir() if p.is_file() and pattern.match(p.name)]
    if len(matches) <= max_backups:
        return
    matches.sort(key=lambda p: (p.stat().st_mtime_ns, p.name), reverse=True)
    for stale in matches[max_backups:]:
        try:
            stale.unlink(missing_ok=True)
        except OSError:
            pass


def _backup_file(src: Path, backups_dir: Path, *, max_backups: int = DEFAULT_MAX_BACKUPS) -> Path | None:
    if not src.exists():
        return None
    backups_dir.mkdir(parents=True, exist_ok=True)
    dest = backups_dir / f"{src.stem}-{_timestamp_slug()}{src.suffix}"
    counter = 1
    while dest.exists():
        dest = backups_dir / f"{src.stem}-{_timestamp_slug()}-{counter}{src.suffix}"
        counter += 1
    shutil.copy2(src, dest)
    try:
        os.chmod(dest, 0o600)
    except OSError:
        pass
    _prune_backups(src, backups_dir, max_backups)
    return dest


def _slugify(name: str) -> str:
    slug = re.sub(r"[^a-zA-Z0-9]+", "-", name.strip().lower()).strip("-")
    if slug:
        return slug
    return f"sub-{uuid.uuid4().hex[:8]}"


def _normalize_portal_urls(raw: Any) -> list[dict[str, str]]:
    if not raw:
        return []
    if not isinstance(raw, list):
        raise ValidationError("portal_urls must be a list")
    out: list[dict[str, str]] = []
    for item in raw:
        if not isinstance(item, dict):
            continue
        url = str(item.get("url", "")).strip()
        if not url:
            continue
        label = str(item.get("label", "")).strip() or url
        out.append({"label": label, "url": url})
    return out


def _normalize_yaml_filename(filename: str, fallback_name: str = "") -> str:
    cleaned = os.path.basename((filename or "").strip())
    if not cleaned:
        base = re.sub(r"[\\/:*?\"<>|\s]+", "-", fallback_name.strip()).strip("-") or f"sub-{uuid.uuid4().hex[:6]}"
        cleaned = f"{base}.yaml"
    if not cleaned.endswith((".yaml", ".yml")):
        cleaned = f"{cleaned}.yaml"
    if cleaned in (".", ".."):
        raise ValidationError("Invalid yaml_filename")
    return cleaned


def load_subscriptions(path: Path = DEFAULT_STORE_FILE) -> list[dict[str, Any]]:
    """Load subscriptions list from local JSON metadata store."""
    with _STORE_LOCK:
        if not path.exists():
            return []
        try:
            data = json.loads(path.read_text(encoding="utf-8"))
        except (OSError, json.JSONDecodeError):
            return []
        if isinstance(data, dict):
            items = data.get("subscriptions")
            if isinstance(items, list):
                return items
        if isinstance(data, list):
            return data
        return []


def save_subscriptions(subscriptions: list[dict[str, Any]], path: Path = DEFAULT_STORE_FILE) -> None:
    """Persist subscriptions list atomically with strict 0600 file permissions."""
    with _STORE_LOCK:
        payload = {
            "version": 1,
            "updated_at": now_str(),
            "subscriptions": subscriptions,
        }
        _atomic_write_text(path, json.dumps(payload, ensure_ascii=False, indent=2) + "\n", mode=0o600)


def create_subscription(payload: dict[str, Any], path: Path = DEFAULT_STORE_FILE) -> dict[str, Any]:
    """Create and persist a new upstream subscription entry."""
    name = str(payload.get("name", "")).strip()
    if not name:
        raise ValidationError("Subscription name is required")
    role = str(payload.get("role", "merge")).strip() or "merge"
    if role not in ("base", "merge"):
        raise ValidationError("role must be 'base' or 'merge'")
    items = load_subscriptions(path)
    if role == "base" and any(a.get("role") == "base" for a in items):
        raise ValidationError("A 'base' subscription already exists; use role='merge' for additional upstreams")

    existing_ids = {str(a.get("id")) for a in items}
    sub_id = str(payload.get("id", "")).strip() or _slugify(name)
    if sub_id in existing_ids:
        sub_id = f"{sub_id}-{uuid.uuid4().hex[:4]}"

    item: dict[str, Any] = {
        "id": sub_id,
        "name": name,
        "role": role,
        "enabled": bool(payload.get("enabled", True)),
        "portal_urls": _normalize_portal_urls(payload.get("portal_urls")),
        "subscription_url": str(payload.get("subscription_url", "")).strip(),
        "user_agent": str(payload.get("user_agent", net_mod.DEFAULT_USER_AGENT)).strip()
        or net_mod.DEFAULT_USER_AGENT,
        "yaml_filename": _normalize_yaml_filename(str(payload.get("yaml_filename", "")), name),
        "last_check": None,
    }
    items.append(item)
    save_subscriptions(items, path)
    return item


def update_subscription(
    sub_id: str,
    payload: dict[str, Any],
    path: Path = DEFAULT_STORE_FILE,
) -> dict[str, Any]:
    """Update an existing upstream subscription entry."""
    items = load_subscriptions(path)
    target = next((item for item in items if item.get("id") == sub_id), None)
    if target is None:
        raise NotFoundError(f"Subscription not found: {sub_id}")

    if "name" in payload:
        name = str(payload["name"]).strip()
        if not name:
            raise ValidationError("Subscription name cannot be empty")
        target["name"] = name
    if "enabled" in payload:
        target["enabled"] = bool(payload["enabled"])
    if "portal_urls" in payload:
        target["portal_urls"] = _normalize_portal_urls(payload["portal_urls"])
    if "subscription_url" in payload:
        new_url_val = str(payload["subscription_url"] or "").strip()
        if new_url_val:
            target["subscription_url"] = new_url_val
        elif payload.get("clear_subscription_url"):
            target["subscription_url"] = ""
    if "user_agent" in payload:
        target["user_agent"] = str(payload["user_agent"]).strip() or net_mod.DEFAULT_USER_AGENT
    if "yaml_filename" in payload:
        target["yaml_filename"] = _normalize_yaml_filename(
            str(payload["yaml_filename"]), target.get("name", "")
        )
    save_subscriptions(items, path)
    return target


def delete_subscription(sub_id: str, path: Path = DEFAULT_STORE_FILE) -> dict[str, Any]:
    """Delete a non-base subscription entry from metadata store."""
    items = load_subscriptions(path)
    idx = next((i for i, item in enumerate(items) if item.get("id") == sub_id), -1)
    if idx < 0:
        raise NotFoundError(f"Subscription not found: {sub_id}")
    if items[idx].get("role") == "base":
        raise ValidationError("Cannot delete the 'base' primary subscription")
    removed = items.pop(idx)
    save_subscriptions(items, path)
    return removed


def _check_account_expired(userinfo: dict[str, Any], now_ts: float | None = None) -> str | None:
    ts = now_ts if now_ts is not None else time.time()
    expire = userinfo.get("expire")
    if isinstance(expire, (int, float)) and expire > 0 and expire < ts:
        date_str = userinfo.get("expire_date") or str(int(expire))
        return f"Account expired ({date_str})"
    total = userinfo.get("total")
    remaining = userinfo.get("remaining")
    if isinstance(total, (int, float)) and total > 0 and isinstance(remaining, (int, float)) and remaining <= 0:
        return "Remaining traffic exhausted (<= 0)"
    return None


def _run_compiler(compiler_config: Path, *, no_reload: bool = False) -> dict[str, Any]:
    try:
        summary = compile_config(compiler_config, dry_run=False, verbose=False, no_reload=no_reload)
        return {
            "ok": True,
            "output_path": str(summary.output_path) if summary.output_path else None,
            "total_proxies": summary.total_proxies,
            "chain_nodes": summary.chain_nodes,
            "delivery_actions": list(summary.delivery_actions),
            "output": (
                f"compiled total_proxies={summary.total_proxies} "
                f"chain_nodes={summary.chain_nodes} -> {summary.output_path}"
            ),
        }
    except (CompileError, OSError) as exc:
        return {
            "ok": False,
            "error": f"{type(exc).__name__}: {exc}",
            "output": f"{type(exc).__name__}: {exc}",
        }


def check_and_apply_subscription(
    sub_id: str,
    mode: str = "apply",
    new_url: str | None = None,
    *,
    store_file: Path = DEFAULT_STORE_FILE,
    raw_dir: Path = DEFAULT_RAW_DIR,
    backups_dir: Path = DEFAULT_BACKUPS_DIR,
    max_backups: int = DEFAULT_MAX_BACKUPS,
    compiler_config: Path | None = None,
    interface_override: str | None = None,
    iface_detector: Callable[[str | None], str] | None = None,
    fetcher: Callable[..., dict[str, Any]] | None = None,
    prober: Callable[..., dict[str, Any]] | None = None,
    compiler_runner: Callable[[Path], dict[str, Any]] | None = None,
    apply_lock: threading.Lock | None = None,
    now_ts: float | None = None,
) -> dict[str, Any]:
    """Run four-state check on a single subscription, optionally writing raw YAML and recompiling."""
    if mode not in ("apply", "check_only", "force_regenerate"):
        raise ValidationError(f"Unsupported mode: {mode}")

    lock = apply_lock or _APPLY_LOCK
    need_lock = mode in ("apply", "force_regenerate")
    if need_lock and not lock.acquire(blocking=False):
        raise BusyError("Another subscription sync or compile job is already running; please retry shortly")

    try:
        items = load_subscriptions(store_file)
        sub = next((item for item in items if item.get("id") == sub_id), None)
        if sub is None:
            raise NotFoundError(f"Subscription not found: {sub_id}")

        stored_url = str(sub.get("subscription_url", "")).strip()
        target_url = str(new_url).strip() if new_url is not None and str(new_url).strip() else stored_url
        is_new_url = bool(target_url and target_url != stored_url)

        if not target_url:
            report: dict[str, Any] = {
                "checked_at": now_str(),
                "subscription_id": sub_id,
                "name": sub.get("name"),
                "status": "fetch_failed",
                "mode": mode,
                "is_new_url": False,
                "message": "Subscription URL is not configured",
                "error": "empty subscription_url",
                "applied": False,
            }
            sub["last_check"] = report
            save_subscriptions(items, store_file)
            return report

        detect = iface_detector or net_mod.detect_physical_interface
        try:
            iface = detect(interface_override)
        except Exception as exc:  # noqa: BLE001
            report = {
                "checked_at": now_str(),
                "subscription_id": sub_id,
                "name": sub.get("name"),
                "status": "fetch_failed",
                "mode": mode,
                "is_new_url": is_new_url,
                "message": "Physical interface detection failed; circuit-broken without modifying local files",
                "error": str(exc),
                "applied": False,
            }
            sub["last_check"] = report
            save_subscriptions(items, store_file)
            return report

        do_fetch = fetcher or net_mod.fetch_subscription
        fetch_res = do_fetch(
            target_url,
            sub.get("user_agent") or net_mod.DEFAULT_USER_AGENT,
            iface,
        )
        bind_meta: dict[str, Any] = {}
        if fetch_res.get("curl_bind_mode"):
            bind_meta["curl_bind_mode"] = fetch_res["curl_bind_mode"]
        if fetch_res.get("curl_bind_warning"):
            bind_meta["curl_bind_warning"] = fetch_res["curl_bind_warning"]

        if not fetch_res.get("ok"):
            report = {
                "checked_at": now_str(),
                "subscription_id": sub_id,
                "name": sub.get("name"),
                "status": "fetch_failed",
                "mode": mode,
                "iface": iface,
                "resolved_ip": fetch_res.get("resolved_ip"),
                "http_code": fetch_res.get("http_code", 0),
                "is_new_url": is_new_url,
                "message": f"Subscription fetch failed: {fetch_res.get('error', 'unknown error')}",
                "error": fetch_res.get("error"),
                "applied": False,
                **bind_meta,
            }
            sub["last_check"] = report
            save_subscriptions(items, store_file)
            return report

        body_text = str(fetch_res.get("body", ""))
        userinfo = fetch_res.get("userinfo") or {}
        proxies, parse_err = diff_mod.parse_clash_proxies(body_text)
        if parse_err or proxies is None:
            report = {
                "checked_at": now_str(),
                "subscription_id": sub_id,
                "name": sub.get("name"),
                "status": "fetch_failed",
                "mode": mode,
                "iface": iface,
                "resolved_ip": fetch_res.get("resolved_ip"),
                "http_code": fetch_res.get("http_code", 200),
                "account": userinfo,
                "is_new_url": is_new_url,
                "message": f"Invalid Clash YAML payload: {parse_err}",
                "error": parse_err,
                "applied": False,
            }
            sub["last_check"] = report
            save_subscriptions(items, store_file)
            return report

        fake_keywords = diff_mod.load_fake_node_keywords(compiler_config)
        new_real, fake_count = diff_mod.filter_real_proxies(proxies, fake_keywords)

        local_yaml_path = raw_dir / str(sub.get("yaml_filename", ""))
        old_real: list[dict[str, Any]] = []
        local_exists = local_yaml_path.exists()
        if local_exists:
            try:
                old_proxies, _ = diff_mod.parse_clash_proxies(
                    local_yaml_path.read_text(encoding="utf-8", errors="replace")
                )
                if old_proxies:
                    old_real, _ = diff_mod.filter_real_proxies(old_proxies, fake_keywords)
            except OSError:
                old_real = []

        diff = diff_mod.diff_real_proxies(old_real, new_real)

        expire_reason = _check_account_expired(userinfo, now_ts=now_ts)
        if expire_reason:
            report = {
                "checked_at": now_str(),
                "subscription_id": sub_id,
                "name": sub.get("name"),
                "status": "suspected_expired",
                "mode": mode,
                "iface": iface,
                "resolved_ip": fetch_res.get("resolved_ip"),
                "http_code": fetch_res.get("http_code", 200),
                "account": userinfo,
                "nodes": {"total": len(proxies), "real": len(new_real), "fake": fake_count},
                "diff": diff,
                "is_new_url": is_new_url,
                "message": f"Suspected expired or depleted: {expire_reason}; local files preserved",
                "error": expire_reason,
                "applied": False,
            }
            sub["last_check"] = report
            save_subscriptions(items, store_file)
            return report

        if not new_real:
            reason = "Zero real proxy nodes remained after filtering info banners"
            report = {
                "checked_at": now_str(),
                "subscription_id": sub_id,
                "name": sub.get("name"),
                "status": "suspected_expired",
                "mode": mode,
                "iface": iface,
                "resolved_ip": fetch_res.get("resolved_ip"),
                "http_code": fetch_res.get("http_code", 200),
                "account": userinfo,
                "nodes": {"total": len(proxies), "real": 0, "fake": fake_count},
                "diff": diff,
                "is_new_url": is_new_url,
                "message": f"Suspected expired: {reason}; local files preserved",
                "error": reason,
                "applied": False,
            }
            sub["last_check"] = report
            save_subscriptions(items, store_file)
            return report

        do_probe = prober or net_mod.probe_sampled_nodes
        probe_res = do_probe(new_real, iface)
        if probe_res.get("total", 0) > 0 and probe_res.get("reachable", 0) == 0:
            reason = f"All {probe_res['total']} sampled endpoints unreachable (0/{probe_res['total']})"
            report = {
                "checked_at": now_str(),
                "subscription_id": sub_id,
                "name": sub.get("name"),
                "status": "suspected_expired",
                "mode": mode,
                "iface": iface,
                "resolved_ip": fetch_res.get("resolved_ip"),
                "http_code": fetch_res.get("http_code", 200),
                "account": userinfo,
                "nodes": {"total": len(proxies), "real": len(new_real), "fake": fake_count},
                "diff": diff,
                "probe": probe_res,
                "is_new_url": is_new_url,
                "message": f"Suspected expired/dead upstream: {reason}; local files preserved",
                "error": reason,
                "applied": False,
            }
            sub["last_check"] = report
            save_subscriptions(items, store_file)
            return report

        has_changes = diff["has_changes"] or (not local_exists)
        status = "updated" if has_changes else "unchanged"

        report = {
            "checked_at": now_str(),
            "subscription_id": sub_id,
            "name": sub.get("name"),
            "status": status,
            "mode": mode,
            "iface": iface,
            "resolved_ip": fetch_res.get("resolved_ip"),
            "http_code": fetch_res.get("http_code", 200),
            "account": userinfo,
            "nodes": {"total": len(proxies), "real": len(new_real), "fake": fake_count},
            "diff": diff,
            "probe": probe_res,
            "is_new_url": is_new_url,
            "applied": False,
            **bind_meta,
        }

        if mode == "check_only":
            if status == "updated":
                report["message"] = (
                    f"Dry-run check complete: node changes detected "
                    f"(+{diff['added_count']} / -{diff['removed_count']} / ~{diff['changed_count']}), "
                    f"sampled {probe_res['reachable']}/{probe_res['total']} reachable (not written)"
                )
            else:
                report["message"] = (
                    f"Upstream reachable and unchanged "
                    f"(sampled {probe_res['reachable']}/{probe_res['total']} reachable, not written)"
                )
            sub["last_check"] = report
            save_subscriptions(items, store_file)
            return report

        if is_new_url:
            sub["subscription_url"] = target_url

        if status == "unchanged" and mode == "apply":
            report["message"] = "Upstream reachable and real nodes unchanged; skipped disk write and recompile"
            sub["last_check"] = report
            save_subscriptions(items, store_file)
            return report

        backup_path = _backup_file(local_yaml_path, backups_dir=backups_dir, max_backups=max_backups)
        _atomic_write_text(local_yaml_path, body_text, mode=0o600)
        report["applied"] = True
        report["backup"] = str(backup_path) if backup_path else None

        if compiler_config is not None:
            run_comp = compiler_runner or _run_compiler
            comp_res = run_comp(compiler_config)
            report["compile"] = comp_res
            if comp_res.get("ok"):
                prefix = (
                    "New URL applied and config recompiled"
                    if is_new_url
                    else (
                        "Force-recompiled config"
                        if status == "unchanged"
                        else "Nodes updated and config recompiled"
                    )
                )
                report["message"] = (
                    f"{prefix} (+{diff['added_count']} / -{diff['removed_count']} / ~{diff['changed_count']})"
                )
            else:
                report["message"] = f"Raw YAML updated, but compiler failed: {comp_res.get('error', 'unknown error')}"
                report["error"] = comp_res.get("error")
        else:
            prefix = "New URL applied" if is_new_url else (
                "Raw YAML rewritten (force)" if status == "unchanged" else "Raw YAML updated"
            )
            report["message"] = (
                f"{prefix} (+{diff['added_count']} / -{diff['removed_count']} / ~{diff['changed_count']})"
            )

        sub["last_check"] = report
        save_subscriptions(items, store_file)
        return report
    finally:
        if need_lock:
            lock.release()


def check_all_subscriptions(
    mode: str = "apply",
    **kwargs: Any,
) -> dict[str, Any]:
    """Check (and optionally apply) all enabled subscriptions with configured URLs."""
    store_file = kwargs.get("store_file", DEFAULT_STORE_FILE)
    items = load_subscriptions(store_file)
    results: list[dict[str, Any]] = []
    for item in items:
        if not item.get("enabled", True):
            continue
        if not str(item.get("subscription_url", "")).strip():
            results.append(
                {
                    "subscription_id": item.get("id"),
                    "name": item.get("name"),
                    "status": "skipped",
                    "message": "Subscription URL not configured; skipped",
                }
            )
            continue
        res = check_and_apply_subscription(str(item["id"]), mode=mode, **kwargs)
        results.append(res)
    return {
        "checked_at": now_str(),
        "mode": mode,
        "results": results,
    }


def list_subscriptions_payload(
    *,
    store_file: Path = DEFAULT_STORE_FILE,
    raw_dir: Path = DEFAULT_RAW_DIR,
    interface_override: str | None = None,
    iface_detector: Callable[[str | None], str] | None = None,
    apply_lock: threading.Lock | None = None,
    demo_mode: bool = False,
    include_secrets: bool = False,
) -> dict[str, Any]:
    """Build JSON payload for dashboard and CLI listing (masks subscription URLs by default)."""
    items = load_subscriptions(store_file)
    if not include_secrets:
        items = [sanitize_subscription(item) for item in items]
    detect = iface_detector or net_mod.detect_physical_interface
    iface: str | None = None
    iface_error: str | None = None
    try:
        iface = detect(interface_override)
    except Exception as exc:  # noqa: BLE001
        iface_error = str(exc)
    lock = apply_lock or _APPLY_LOCK
    return {
        "generated": now_str(),
        "demo": demo_mode,
        "interface": iface,
        "interface_error": iface_error,
        "raw_dir": str(raw_dir),
        "busy": lock.locked(),
        "subscriptions": items,
    }
