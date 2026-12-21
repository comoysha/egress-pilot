"""Clash/Mihomo proxy parsing, info-node filtering, and semantic connection-field diffing."""
from __future__ import annotations

from pathlib import Path
from typing import Any

import yaml

DEFAULT_FAKE_KEYWORDS: tuple[str, ...] = (
    "expire",
    "expired",
    "traffic",
    "remaining",
    "reset",
    "renewal",
    "official",
    "website",
    "notice",
    "到期",
    "剩余流量",
    "距离下次重置",
    "套餐到期",
    "套餐",
    "官网",
    "邀请码",
    "导航页",
    "打不开",
    "无法订阅",
    "续费",
    "过期",
    "重置剩余",
)

# Critical connection fields compared when computing semantic proxy diffs.
DIFF_FIELDS: tuple[str, ...] = (
    "type",
    "server",
    "port",
    "uuid",
    "password",
    "cipher",
    "servername",
    "network",
    "flow",
    "reality-opts",
    "ws-opts",
)


def load_fake_node_keywords(config_path: Path | None = None) -> list[str]:
    """Load fake/info node keywords from an optional compiler YAML, falling back to defaults."""
    if config_path is None or not config_path.exists():
        return list(DEFAULT_FAKE_KEYWORDS)
    try:
        data = yaml.safe_load(config_path.read_text(encoding="utf-8"))
    except (OSError, yaml.YAMLError):
        return list(DEFAULT_FAKE_KEYWORDS)
    if not isinstance(data, dict):
        return list(DEFAULT_FAKE_KEYWORDS)
    kws = (data.get("options") or {}).get("fake_node_keywords")
    if isinstance(kws, list) and kws:
        return [str(k) for k in kws if str(k).strip()]
    return list(DEFAULT_FAKE_KEYWORDS)


def parse_clash_proxies(yaml_text: str) -> tuple[list[dict[str, Any]] | None, str | None]:
    """Parse a Clash/Mihomo YAML subscription string and return its proxies list."""
    if not yaml_text or not yaml_text.strip():
        return None, "Subscription payload is empty"
    try:
        data = yaml.safe_load(yaml_text)
    except yaml.YAMLError as exc:
        return None, f"YAML parse error: {type(exc).__name__}"
    if not isinstance(data, dict):
        return None, "Subscription payload is not a valid Clash YAML mapping"
    proxies = data.get("proxies")
    if not isinstance(proxies, list):
        return None, "Clash YAML is missing a `proxies` list"
    return [p for p in proxies if isinstance(p, dict)], None


def is_fake_node(proxy: dict[str, Any], fake_keywords: list[str] | tuple[str, ...] = DEFAULT_FAKE_KEYWORDS) -> bool:
    """Return True if a proxy entry is an account-info / expiry banner node rather than a real server."""
    name = str(proxy.get("name", "")).strip().lower()
    if not name:
        return True
    return any(kw.lower() in name for kw in fake_keywords)


def filter_real_proxies(
    proxies: list[dict[str, Any]],
    fake_keywords: list[str] | tuple[str, ...] = DEFAULT_FAKE_KEYWORDS,
) -> tuple[list[dict[str, Any]], int]:
    """Split real proxy nodes from fake/info banner nodes."""
    real: list[dict[str, Any]] = []
    fake_count = 0
    for proxy in proxies:
        if is_fake_node(proxy, fake_keywords):
            fake_count += 1
        else:
            real.append(proxy)
    return real, fake_count


def _proxy_signature(proxy: dict[str, Any]) -> dict[str, Any]:
    sig: dict[str, Any] = {}
    for field in DIFF_FIELDS:
        if field in proxy and proxy[field] is not None:
            sig[field] = proxy[field]
    return sig


def diff_real_proxies(
    old_proxies: list[dict[str, Any]],
    new_proxies: list[dict[str, Any]],
) -> dict[str, Any]:
    """Compare real proxies by name on critical connection fields, returning added/removed/changed."""
    old_map = {str(p.get("name", "")): _proxy_signature(p) for p in old_proxies}
    new_map = {str(p.get("name", "")): _proxy_signature(p) for p in new_proxies}

    added = sorted(name for name in new_map if name not in old_map)
    removed = sorted(name for name in old_map if name not in new_map)
    changed_items: list[dict[str, Any]] = []

    for name in sorted(set(old_map) & set(new_map)):
        if old_map[name] != new_map[name]:
            changed_fields = sorted(
                k
                for k in set(old_map[name]) | set(new_map[name])
                if old_map[name].get(k) != new_map[name].get(k)
            )
            changed_items.append({"name": name, "fields": changed_fields})

    has_changes = bool(added or removed or changed_items)
    return {
        "has_changes": has_changes,
        "added_count": len(added),
        "removed_count": len(removed),
        "changed_count": len(changed_items),
        "added_sample": added[:10],
        "removed_sample": removed[:10],
        "changed_sample": changed_items[:10],
    }
