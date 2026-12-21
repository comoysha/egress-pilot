"""Declarative Clash/Mihomo chain-proxy profile compiler with AST preservation and safety invariants."""
from __future__ import annotations

import copy
import dataclasses
import ipaddress
import os
import re
import sys
from pathlib import Path
from typing import Any

import yaml as pyyaml
from ruamel.yaml import YAML
from ruamel.yaml.comments import CommentedMap, CommentedSeq

from .delivery import DeliveryError, deliver_output

_URLTEST_ONLY_FIELDS = ("url", "interval", "tolerance", "lazy", "expected-status")
_DEFAULT_FAKE_KEYWORDS = ("Traffic Remaining", "Expired", "剩余流量", "到期")
_BASE_GROUP_OVERRIDE_KEYS = ("url", "interval", "tolerance")
_BASE_GROUP_PROBE_TYPES = {"url-test", "fallback"}

DEFAULT_REGION_AUTO_URL = "https://www.gstatic.com/generate_204"
DEFAULT_REGION_AUTO_INTERVAL = 300
DEFAULT_REGION_AUTO_TOLERANCE = 50
DEFAULT_REGION_AUTO_INSERT_AFTER: tuple[str, ...] = (
    "Proxy",
    "Auto",
    "Fallback",
    "DIRECT",
    "🔰 节点选择",
    "♻️ 自动选择",
    "🎯 全球直连",
    "⚙️ 故障转移",
)
DEFAULT_REGION_AUTO_GROUPS: tuple[dict[str, str], ...] = (
    {
        "name": "JP-Auto",
        "pattern": r"日本|(?<![A-Za-z])JP(?![A-Za-z])|Japan|🇯🇵|Tokyo|Osaka",
    },
    {
        "name": "SG-Auto",
        "pattern": r"新加坡|狮城|(?<![A-Za-z])SG(?![A-Za-z])|Singapore|🇸🇬",
    },
    {
        "name": "US-Auto",
        "pattern": r"美国|(?<![A-Za-z])(?:USA|US)(?![A-Za-z])|America|🇺🇸|Los Angeles|San Jose|Seattle|Phoenix",
    },
)
_REGION_AUTO_TOP_KEYS = {
    "enabled",
    "url",
    "interval",
    "tolerance",
    "groups",
    "extra_shortcut_groups",
    "insert_into_groups",
    "insert_after",
}
_REGION_AUTO_ITEM_KEYS = {"name", "pattern", "keywords", "url", "interval", "tolerance"}


class CompileError(Exception):
    """Base error raised when compilation or input specification fails."""


class NameConflictError(CompileError):
    """Raised when merging proxy definitions produces an incompatible duplicate name."""


class DanglingDialerError(CompileError):
    """Raised when a chained node references a missing dialer-proxy."""


class ValidationError(CompileError):
    """Raised when compiled output violates structural or reference invariants."""


@dataclasses.dataclass
class CompileSummary:
    """Structured report of a profile compilation run."""

    base_real: int
    base_chain_src: int
    extra_chain_src: int
    chain_nodes: int
    relay_nodes: int
    total_proxies: int
    egress_groups: list[str]
    base_group_changes: list[str] = dataclasses.field(default_factory=list)
    github_group: str | None = None
    github_group_type: str | None = None
    direct_cidrs: list[str] = dataclasses.field(default_factory=list)
    dns_changes: list[str] = dataclasses.field(default_factory=list)
    port_change: str = ""
    maintenance_changes: list[str] = dataclasses.field(default_factory=list)
    removed_stats: dict[str, int] = dataclasses.field(default_factory=dict)
    delivery_actions: list[str] = dataclasses.field(default_factory=list)
    output_path: str = ""
    dry_run: bool = False


def load_config(path: Path) -> dict[str, Any]:
    """Load compiler specification YAML and attach base_dir metadata."""
    with open(path, "r", encoding="utf-8") as fh:
        cfg = pyyaml.safe_load(fh)
    if not isinstance(cfg, dict):
        raise CompileError(f"Compiler config must be a YAML mapping: {path}")
    cfg["_base_dir"] = path.resolve().parent
    return cfg


def resolve_path(base_dir: Path, rel: str) -> Path:
    """Resolve an existing input file relative to base_dir."""
    p = Path(rel)
    if not p.is_absolute():
        p = (base_dir / p).resolve()
    if not p.exists():
        raise CompileError(f"File not found: {p}")
    return p


def resolve_path_for_output(base_dir: Path, rel: str) -> Path:
    """Resolve a target output file path relative to base_dir."""
    p = Path(rel)
    if not p.is_absolute():
        p = (base_dir / p).resolve()
    return p


def make_rt_yaml() -> YAML:
    """Create a round-trip YAML serializer preserving formatting and quotes."""
    y = YAML(typ="rt")
    y.preserve_quotes = True
    y.width = 4096
    y.indent(mapping=2, sequence=4, offset=2)
    return y


def load_yaml_rt(path: Path) -> CommentedMap:
    """Load a YAML document preserving AST comments and ordering."""
    y = make_rt_yaml()
    with open(path, "r", encoding="utf-8") as fh:
        data = y.load(fh)
    if not isinstance(data, dict):
        raise CompileError(f"Base profile must be a YAML mapping: {path}")
    return data


def dump_yaml_rt(data: CommentedMap, out_path: Path, overwrite: bool) -> None:
    """Atomically write compiled YAML to out_path."""
    if out_path.exists() and not overwrite:
        raise CompileError(f"Output exists and overwrite=false: {out_path}")
    out_path.parent.mkdir(parents=True, exist_ok=True)
    tmp = out_path.with_suffix(out_path.suffix + ".tmp")
    y = make_rt_yaml()
    with open(tmp, "w", encoding="utf-8") as fh:
        y.dump(data, fh)
    os.replace(tmp, out_path)


def is_fake_name(name: str, keywords: list[str]) -> bool:
    """Return True if a proxy name matches provider metadata noise keywords."""
    return any(k in name for k in keywords)


def real_proxy_names(base: CommentedMap, fake_keywords: list[str]) -> list[str]:
    """Collect real proxy node names from base proxies in original order."""
    out: list[str] = []
    for p in base.get("proxies", []) or []:
        n = p.get("name")
        if n and not is_fake_name(str(n), fake_keywords):
            out.append(str(n))
    return out


def extract_group_real_members(
    base: CommentedMap,
    group_name: str,
    real_names: set[str],
    fake_keywords: list[str],
) -> list[str]:
    """Extract non-metadata concrete proxy members belonging to a named group."""
    groups = base.get("proxy-groups", []) or []
    grp = next((g for g in groups if g.get("name") == group_name), None)
    if grp is None:
        raise CompileError(f"proxy-group not found in base: {group_name}")
    out: list[str] = []
    for m in grp.get("proxies", []) or []:
        s = str(m)
        if s in ("DIRECT", "REJECT"):
            continue
        if is_fake_name(s, fake_keywords):
            continue
        if s not in real_names:
            continue
        out.append(s)
    return out


def filter_real_proxies(profile: dict[str, Any], fake_keywords: list[str]) -> list[dict[str, Any]]:
    """Filter out metadata/fake proxies from a subscription dictionary."""
    out: list[dict[str, Any]] = []
    for p in profile.get("proxies", []) or []:
        n = p.get("name")
        if n is None or is_fake_name(str(n), fake_keywords):
            continue
        out.append(p)
    return out


def _proxy_name_index(base: CommentedMap) -> dict[str, dict[str, Any]]:
    return {str(p["name"]): p for p in (base.get("proxies", []) or []) if p.get("name") is not None}


def _egress_group_cfg(cfg: dict[str, Any]) -> dict[str, Any]:
    return cfg.get("egress_group") or cfg.get("residential_group") or {}


def _relay_nodes_cfg(cfg: dict[str, Any]) -> list[dict[str, Any]]:
    return list(cfg.get("relay_nodes") or cfg.get("vps_nodes") or [])


def _configured_region_group_names(cfg: dict[str, Any]) -> list[str]:
    bg = cfg.get("base_groups")
    if not isinstance(bg, dict) or bg.get("enabled") is not True:
        return []
    rag = bg.get("region_auto_groups")
    if not isinstance(rag, dict) or rag.get("enabled") is not True:
        return []
    raw_groups = rag.get("groups")
    if raw_groups is None:
        return [g["name"] for g in DEFAULT_REGION_AUTO_GROUPS]
    if not isinstance(raw_groups, list):
        return []
    return [
        g["name"].strip()
        for g in raw_groups
        if isinstance(g, dict) and isinstance(g.get("name"), str) and g["name"].strip()
    ]


def managed_group_names(cfg: dict[str, Any]) -> list[str]:
    """Return group names owned by this compiler for idempotent cleanup."""
    rg = _egress_group_cfg(cfg)
    split = rg.get("split", {}) or {}
    names: list[str] = []
    if split.get("enabled"):
        names += [g["name"] for g in split.get("groups", []) or []]
        if split.get("other_group_name"):
            names.append(split["other_group_name"])
        vg = split.get("relay_group") or split.get("vps_group") or {}
        if vg.get("name"):
            names.append(vg["name"])
    elif rg.get("name"):
        names.append(rg["name"])
    github_cfg = cfg.get("github_group", {}) or {}
    if github_cfg.get("enabled") and github_cfg.get("name"):
        names.append(github_cfg["name"])
    for rname in _configured_region_group_names(cfg):
        if rname not in names:
            names.append(rname)
    return names


def _validate_probe_fields(
    spec: dict[str, Any],
    label: str,
    *,
    allow_defaults: bool = False,
) -> dict[str, Any]:
    clean: dict[str, Any] = {}
    if "url" in spec and spec["url"] is not None:
        url_val = spec["url"]
        if not isinstance(url_val, str) or not url_val.strip():
            raise CompileError(f"{label}.url must be a non-empty string")
        clean["url"] = url_val.strip()
    elif "url" in spec and not allow_defaults:
        raise CompileError(f"{label}.url must be a non-empty string")
    if "interval" in spec and spec["interval"] is not None:
        iv = spec["interval"]
        if isinstance(iv, bool) or not isinstance(iv, int) or iv <= 0:
            raise CompileError(f"{label}.interval must be a positive integer")
        clean["interval"] = iv
    elif "interval" in spec and not allow_defaults:
        raise CompileError(f"{label}.interval must be a positive integer")
    if "tolerance" in spec and spec["tolerance"] is not None:
        tol = spec["tolerance"]
        if isinstance(tol, bool) or not isinstance(tol, int) or tol < 0:
            raise CompileError(f"{label}.tolerance must be a non-negative integer")
        clean["tolerance"] = tol
    elif "tolerance" in spec and not allow_defaults:
        raise CompileError(f"{label}.tolerance must be a non-negative integer")
    return clean


def _validate_nonempty_str_list(raw: Any, label: str) -> list[str]:
    if raw is None:
        return []
    if not isinstance(raw, list):
        raise CompileError(f"{label} must be a list")
    out: list[str] = []
    seen: set[str] = set()
    for item in raw:
        if not isinstance(item, str) or not item.strip():
            raise CompileError(f"{label} items must be non-empty strings")
        if item not in seen:
            seen.add(item)
            out.append(item)
    return out


def apply_base_groups(
    base: CommentedMap,
    cfg: dict[str, Any],
    merged_proxy_names: list[str],
    fake_keywords: list[str],
) -> list[str]:
    """Enhance base proxy groups with multi-upstream merge, fake-node cleanup, overrides, and region url-test groups."""
    opts = cfg.get("base_groups")
    if opts is None:
        return []
    if not isinstance(opts, dict):
        raise CompileError("base_groups must be a mapping")
    enabled = opts.get("enabled", False)
    if not isinstance(enabled, bool):
        raise CompileError("base_groups.enabled must be a boolean")
    if not enabled:
        return []

    strip_fake = opts.get("strip_fake_nodes", True)
    if not isinstance(strip_fake, bool):
        raise CompileError("base_groups.strip_fake_nodes must be a boolean")

    strip_fake_all = opts.get("strip_fake_all_groups", False)
    if not isinstance(strip_fake_all, bool):
        raise CompileError("base_groups.strip_fake_all_groups must be a boolean")

    targets = _validate_nonempty_str_list(
        opts.get("merge_into_groups", []),
        "base_groups.merge_into_groups",
    )

    raw_overrides = opts.get("group_overrides", {})
    if raw_overrides is None:
        raw_overrides = {}
    if not isinstance(raw_overrides, dict):
        raise CompileError("base_groups.group_overrides must be a mapping")

    validated_overrides: dict[str, dict[str, Any]] = {}
    for gname, spec in raw_overrides.items():
        if not isinstance(gname, str) or not gname.strip():
            raise CompileError("base_groups.group_overrides keys must be non-empty strings")
        if not isinstance(spec, dict):
            raise CompileError(f"base_groups.group_overrides[{gname}] must be a mapping")
        unknown_keys = set(spec.keys()) - set(_BASE_GROUP_OVERRIDE_KEYS)
        if unknown_keys:
            raise CompileError(
                f"base_groups.group_overrides[{gname}] has unsupported keys: {sorted(unknown_keys)}"
            )
        validated_overrides[gname] = _validate_probe_fields(
            spec,
            f"base_groups.group_overrides[{gname}]",
        )

    rag_raw = opts.get("region_auto_groups")
    rag_plan: dict[str, Any] | None = None
    if rag_raw is not None:
        if not isinstance(rag_raw, dict):
            raise CompileError("base_groups.region_auto_groups must be a mapping")
        unknown_rag_keys = set(rag_raw.keys()) - _REGION_AUTO_TOP_KEYS
        if unknown_rag_keys:
            raise CompileError(
                f"base_groups.region_auto_groups has unsupported keys: {sorted(unknown_rag_keys)}"
            )
        rag_enabled = rag_raw.get("enabled", False)
        if not isinstance(rag_enabled, bool):
            raise CompileError("base_groups.region_auto_groups.enabled must be a boolean")
        if rag_enabled:
            top_probe = _validate_probe_fields(
                rag_raw,
                "base_groups.region_auto_groups",
                allow_defaults=True,
            )
            default_url = top_probe.get("url", DEFAULT_REGION_AUTO_URL)
            default_interval = top_probe.get("interval", DEFAULT_REGION_AUTO_INTERVAL)
            default_tolerance = top_probe.get("tolerance", DEFAULT_REGION_AUTO_TOLERANCE)

            raw_region_items = rag_raw.get("groups")
            if raw_region_items is None:
                raw_region_items = [dict(g) for g in DEFAULT_REGION_AUTO_GROUPS]
            elif not isinstance(raw_region_items, list):
                raise CompileError("base_groups.region_auto_groups.groups must be a list")

            validated_regions: list[dict[str, Any]] = []
            seen_region_names: set[str] = set()
            for idx, item in enumerate(raw_region_items):
                item_label = f"base_groups.region_auto_groups.groups[{idx}]"
                if not isinstance(item, dict):
                    raise CompileError(f"{item_label} must be a mapping")
                unknown_item_keys = set(item.keys()) - _REGION_AUTO_ITEM_KEYS
                if unknown_item_keys:
                    raise CompileError(
                        f"{item_label} has unsupported keys: {sorted(unknown_item_keys)}"
                    )
                rname = item.get("name")
                if not isinstance(rname, str) or not rname.strip():
                    raise CompileError(f"{item_label}.name must be a non-empty string")
                rname = rname.strip()
                if rname in seen_region_names:
                    raise CompileError(f"base_groups.region_auto_groups.groups duplicate name: {rname}")
                seen_region_names.add(rname)

                compiled_pat: re.Pattern[str] | None = None
                if "pattern" in item and item["pattern"] is not None:
                    pat_val = item["pattern"]
                    if not isinstance(pat_val, str) or not pat_val.strip():
                        raise CompileError(f"{item_label}.pattern must be a non-empty string")
                    try:
                        compiled_pat = re.compile(pat_val, re.IGNORECASE)
                    except re.error as exc:
                        raise CompileError(f"{item_label}.pattern invalid regex ({pat_val}): {exc}") from exc

                keywords_val: list[str] = []
                if "keywords" in item and item["keywords"] is not None:
                    keywords_val = _validate_nonempty_str_list(item["keywords"], f"{item_label}.keywords")
                    if not keywords_val:
                        raise CompileError(f"{item_label}.keywords must not be empty")

                if compiled_pat is None and not keywords_val:
                    raise CompileError(f"{item_label} must specify pattern or keywords")

                item_probe = _validate_probe_fields(item, item_label, allow_defaults=True)
                validated_regions.append({
                    "name": rname,
                    "pattern": compiled_pat,
                    "keywords": [k.lower() for k in keywords_val],
                    "url": item_probe.get("url", default_url),
                    "interval": item_probe.get("interval", default_interval),
                    "tolerance": item_probe.get("tolerance", default_tolerance),
                })

            extra_shortcuts = _validate_nonempty_str_list(
                rag_raw.get("extra_shortcut_groups", []),
                "base_groups.region_auto_groups.extra_shortcut_groups",
            )
            insert_targets = _validate_nonempty_str_list(
                rag_raw.get("insert_into_groups", []),
                "base_groups.region_auto_groups.insert_into_groups",
            )
            raw_insert_after = rag_raw.get("insert_after")
            if raw_insert_after is None:
                insert_after = list(DEFAULT_REGION_AUTO_INSERT_AFTER)
            else:
                insert_after = _validate_nonempty_str_list(
                    raw_insert_after,
                    "base_groups.region_auto_groups.insert_after",
                )

            rag_plan = {
                "regions": validated_regions,
                "extra_shortcuts": extra_shortcuts,
                "insert_targets": insert_targets,
                "insert_after": set(insert_after),
            }

    groups = base.get("proxy-groups", []) or []
    group_by_name = {
        str(g.get("name")): g
        for g in groups
        if isinstance(g, dict) and g.get("name") is not None
    }

    for gname in targets:
        if gname not in group_by_name:
            raise CompileError(f"base_groups.merge_into_groups: proxy-group not found: {gname}")
    for gname in validated_overrides:
        if gname not in group_by_name:
            raise CompileError(f"base_groups.group_overrides: proxy-group not found: {gname}")
        gtype = str(group_by_name[gname].get("type") or "").strip().lower()
        if gtype not in _BASE_GROUP_PROBE_TYPES:
            raise CompileError(
                f"base_groups.group_overrides[{gname}] only supports url-test/fallback, got: {gtype}"
            )
    if rag_plan is not None:
        for gname in rag_plan["insert_targets"]:
            if gname not in group_by_name:
                raise CompileError(
                    f"base_groups.region_auto_groups.insert_into_groups: proxy-group not found: {gname}"
                )

    summaries: list[str] = []
    cleaned_groups: set[str] = set()

    for gname in targets:
        grp = group_by_name[gname]
        orig_members = list(grp.get("proxies") or [])
        new_members: list[str] = []
        seen: set[str] = set()
        removed_fake = 0
        for m in orig_members:
            s = str(m)
            if strip_fake and is_fake_name(s, fake_keywords):
                removed_fake += 1
                continue
            if s not in seen:
                seen.add(s)
                new_members.append(s)
        added = 0
        for name in merged_proxy_names:
            s = str(name)
            if strip_fake and is_fake_name(s, fake_keywords):
                continue
            if s not in seen:
                seen.add(s)
                new_members.append(s)
                added += 1
        grp["proxies"] = new_members
        cleaned_groups.add(gname)
        summaries.append(
            f"{gname}: members={len(new_members)} (removed_fake={removed_fake}, added={added})"
        )

    for gname, spec in validated_overrides.items():
        grp = group_by_name[gname]
        gtype = str(grp.get("type") or "").strip().lower()
        applied: list[str] = []
        if "url" in spec:
            grp["url"] = spec["url"]
            applied.append(f"url={spec['url']}")
        if "interval" in spec:
            grp["interval"] = spec["interval"]
            applied.append(f"interval={spec['interval']}")
        if "tolerance" in spec and gtype == "url-test":
            grp["tolerance"] = spec["tolerance"]
            applied.append(f"tolerance={spec['tolerance']}")
        if applied:
            summaries.append(f"{gname} ({gtype}): {', '.join(applied)}")

    if rag_plan is not None:
        chain_prefix = str(cfg.get("chain_node_prefix") or "")
        relay_name_set = {
            str(n.get("name"))
            for n in _relay_nodes_cfg(cfg)
            if isinstance(n, dict) and n.get("name")
        }
        candidate_real_nodes: list[str] = []
        seen_candidates: set[str] = set()
        for p in base.get("proxies", []) or []:
            if not isinstance(p, dict) or not p.get("name"):
                continue
            nm = str(p["name"])
            if is_fake_name(nm, fake_keywords):
                continue
            if chain_prefix and nm.startswith(chain_prefix):
                continue
            if nm in relay_name_set:
                continue
            if nm not in seen_candidates:
                seen_candidates.add(nm)
                candidate_real_nodes.append(nm)
        for nm in merged_proxy_names:
            s = str(nm)
            if not s or is_fake_name(s, fake_keywords):
                continue
            if chain_prefix and s.startswith(chain_prefix):
                continue
            if s in relay_name_set:
                continue
            if s not in seen_candidates:
                seen_candidates.add(s)
                candidate_real_nodes.append(s)

        created_region_names: list[str] = []
        skipped_region_names: set[str] = set()
        for spec in rag_plan["regions"]:
            rname = spec["name"]
            pat = spec["pattern"]
            kws = spec["keywords"]
            matched: list[str] = []
            for nm in candidate_real_nodes:
                if (pat is not None and pat.search(nm)) or (
                    kws and any(kw in nm.lower() for kw in kws)
                ):
                    matched.append(nm)
            if not matched:
                skipped_region_names.add(rname)
                summaries.append(f"{rname}: skipped (0 matched nodes)")
                continue
            rgrp = {
                "name": rname,
                "type": "url-test",
                "url": spec["url"],
                "interval": spec["interval"],
                "tolerance": spec["tolerance"],
                "proxies": matched,
            }
            upsert_group(base, rgrp)
            group_by_name[rname] = rgrp
            cleaned_groups.add(rname)
            created_region_names.append(rname)
            summaries.append(
                f"{rname} (url-test): members={len(matched)}, "
                f"interval={spec['interval']}, tolerance={spec['tolerance']}"
            )

        shortcuts: list[str] = list(created_region_names)
        for extra in rag_plan["extra_shortcuts"]:
            if extra in group_by_name and extra not in shortcuts:
                shortcuts.append(extra)

        insert_after_set = rag_plan["insert_after"]
        for gname in rag_plan["insert_targets"]:
            grp = group_by_name[gname]
            orig_members = list(grp.get("proxies") or [])
            cleaned: list[str] = []
            cleaned_set: set[str] = set()
            removed_fake = 0
            for m in orig_members:
                s = str(m)
                if strip_fake and is_fake_name(s, fake_keywords):
                    removed_fake += 1
                    continue
                if s in skipped_region_names:
                    continue
                if s not in cleaned_set:
                    cleaned_set.add(s)
                    cleaned.append(s)
            idx = 0
            while idx < len(cleaned) and cleaned[idx] in insert_after_set:
                idx += 1
            to_add = [s for s in shortcuts if s != gname and s not in cleaned_set]
            cleaned[idx:idx] = to_add
            grp["proxies"] = cleaned
            cleaned_groups.add(gname)
            summaries.append(
                f"{gname}: inserted={to_add} (removed_fake={removed_fake}, members={len(cleaned)})"
            )

    if strip_fake and strip_fake_all:
        total_removed = 0
        touched_groups = 0
        for g in base.get("proxy-groups", []) or []:
            if not isinstance(g, dict):
                continue
            gname = str(g.get("name") or "")
            if gname in cleaned_groups:
                continue
            orig_members = list(g.get("proxies") or [])
            new_members = [str(m) for m in orig_members if not is_fake_name(str(m), fake_keywords)]
            removed = len(orig_members) - len(new_members)
            if removed > 0 and new_members:
                g["proxies"] = new_members
                total_removed += removed
                touched_groups += 1
        if total_removed > 0:
            summaries.append(
                f"strip_fake_all_groups: removed {total_removed} fake entries from {touched_groups} groups"
            )

    return summaries


def build_selector_group(base: CommentedMap, cfg: dict[str, Any]) -> dict[str, Any] | None:
    """Clone a source group as either manual `select` (for deterministic rotation) or `url-test`."""
    if not cfg or not cfg.get("enabled"):
        return None
    source_name = cfg.get("source_group", "Auto")
    source = next(
        (g for g in (base.get("proxy-groups", []) or []) if g.get("name") == source_name),
        None,
    )
    if source is None:
        raise CompileError(f"Selector group source not found: {source_name}")
    group_type = str(cfg.get("type") or "url-test").strip().lower()
    if group_type not in {"url-test", "select"}:
        raise CompileError(f"github_group.type only supports url-test or select, got: {group_type}")
    group = copy.deepcopy(dict(source))
    group["name"] = cfg.get("name", "GitHub")
    group["type"] = group_type
    if group_type == "select":
        for key in _URLTEST_ONLY_FIELDS:
            group.pop(key, None)
        return group
    group["url"] = cfg.get("url", "https://github.com/")
    group["interval"] = int(cfg.get("interval", 300))
    return group


def purge_previous_generation(base: CommentedMap, prefix: str, group_names: list[str]) -> None:
    """Remove previously compiled chain nodes and managed groups so compilation is idempotent."""
    proxies = base.get("proxies", []) or []
    keep = [p for p in proxies if not str(p.get("name", "")).startswith(prefix)]
    base["proxies"] = keep if isinstance(proxies, CommentedSeq) else keep
    if "proxy-groups" in base:
        drop = set(group_names)
        base["proxy-groups"] = [g for g in base["proxy-groups"] if g.get("name") not in drop]


def merge_proxy_defs(
    base: CommentedMap,
    defs: list[dict[str, Any]],
    on_conflict: str,
    source_label: str,
) -> list[str]:
    """Append proxy definitions into base.proxies, handling duplicate names deterministically."""
    idx = _proxy_name_index(base)
    out_names: list[str] = []
    if "proxies" not in base or base["proxies"] is None:
        base["proxies"] = []
    proxies = base["proxies"]
    for d in defs:
        name = str(d.get("name"))
        if name in idx:
            existing = idx[name]
            same = (
                existing.get("server") == d.get("server")
                and existing.get("port") == d.get("port")
                and existing.get("type") == d.get("type")
            )
            if same:
                out_names.append(name)
                continue
            if on_conflict == "error":
                raise NameConflictError(
                    f"node name conflict from {source_label}: '{name}' "
                    f"existing={existing.get('server')}:{existing.get('port')} "
                    f"new={d.get('server')}:{d.get('port')}"
                )
            if on_conflict == "skip":
                out_names.append(name)
                continue
            if on_conflict == "rename":
                new_name = f"{name}__{source_label}"
                renamed = dict(d)
                renamed["name"] = new_name
                proxies.append(renamed)
                idx[new_name] = renamed
                out_names.append(new_name)
                continue
            raise CompileError(f"unknown on_name_conflict: {on_conflict}")
        proxies.append(d)
        idx[name] = d
        out_names.append(name)
    return out_names


def add_relay_nodes(base: CommentedMap, relay_nodes: list[dict[str, Any]], on_conflict: str) -> list[str]:
    """Merge optional self-hosted relay nodes into base.proxies."""
    return merge_proxy_defs(base, relay_nodes, on_conflict, source_label="relay")


def build_chain_nodes(
    source_names: list[str],
    socks5: dict[str, Any],
    prefix: str,
    name_index: dict[str, dict[str, Any]],
) -> list[dict[str, Any]]:
    """Construct static egress chain nodes bound to transit proxies via dialer-proxy."""
    out: list[dict[str, Any]] = []
    for src in source_names:
        if src not in name_index:
            raise DanglingDialerError(f"chain source missing in proxies: {src}")
        out.append({
            "name": f"{prefix}{src}",
            "type": "socks5",
            "server": socks5["server"],
            "port": socks5["port"],
            "username": socks5["username"],
            "password": socks5["password"],
            "udp": bool(socks5.get("udp", True)),
            "dialer-proxy": src,
        })
    return out


def upsert_group(base: CommentedMap, group: dict[str, Any]) -> None:
    """Insert or replace a proxy-group by name."""
    if "proxy-groups" not in base or base["proxy-groups"] is None:
        base["proxy-groups"] = []
    groups = base["proxy-groups"]
    for i, g in enumerate(groups):
        if g.get("name") == group["name"]:
            groups[i] = group
            return
    groups.append(group)


def build_egress_group(chain_names: list[str], relay_names: list[str], rg: dict[str, Any]) -> dict[str, Any]:
    """Build a unified fixed-egress group from chained nodes and optional relay nodes."""
    order = rg.get("member_order", "chain_first")
    include_relay = rg.get("include_relay", rg.get("include_vps", True))
    extra = list(relay_names) if include_relay else []
    members = list(chain_names) + extra if order == "chain_first" else extra + list(chain_names)
    if rg.get("prepend_direct"):
        members = ["DIRECT"] + members
    gtype = str(rg.get("type", "fallback"))
    grp: dict[str, Any] = {
        "name": rg["name"],
        "type": gtype,
        "proxies": members,
    }
    if gtype != "select":
        grp["url"] = rg.get("url", "http://www.gstatic.com/generate_204")
        grp["interval"] = rg.get("interval", 600)
        if gtype == "url-test" and rg.get("tolerance") is not None:
            grp["tolerance"] = rg["tolerance"]
    return grp


def build_split_groups(
    chain_nodes: list[dict[str, Any]],
    relay_names: list[str],
    name_index: dict[str, dict[str, Any]],
    rg_cfg: dict[str, Any],
) -> tuple[list[dict[str, Any]], list[str], dict[str, int]]:
    """Split chained nodes into protocol-specific groups plus an optional relay group."""
    split = rg_cfg["split"]
    common: dict[str, Any] = {
        "type": rg_cfg.get("type", "fallback"),
        "url": rg_cfg.get("url", "http://www.gstatic.com/generate_204"),
        "interval": rg_cfg.get("interval", 600),
    }
    if common["type"] == "url-test" and rg_cfg.get("tolerance") is not None:
        common["tolerance"] = rg_cfg["tolerance"]

    type_to_group: dict[str, str] = {}
    for g in split["groups"]:
        for t in g["types"]:
            type_to_group[str(t).lower()] = g["name"]

    buckets: dict[str, list[str]] = {g["name"]: [] for g in split["groups"]}
    other_members: list[str] = []
    unmatched: dict[str, int] = {}
    for cn in chain_nodes:
        dp = cn.get("dialer-proxy")
        ftype = str((name_index.get(str(dp)) or {}).get("type", "")).lower()
        gname = type_to_group.get(ftype)
        if gname:
            buckets[gname].append(cn["name"])
        else:
            other_members.append(cn["name"])
            unmatched[ftype] = unmatched.get(ftype, 0) + 1

    groups: list[dict[str, Any]] = []
    target_members: list[str] = []
    for g in split["groups"]:
        members = buckets[g["name"]]
        if not members:
            continue
        groups.append({"name": g["name"], **common, "proxies": members})
        target_members.append(g["name"])

    if other_members:
        other_name = split.get("other_group_name")
        if not other_name:
            raise CompileError(
                f"Unmatched transit protocol types without other_group_name: {sorted(unmatched)}"
            )
        groups.append({"name": other_name, **common, "proxies": other_members})
        target_members.append(other_name)

    vg = split.get("relay_group") or split.get("vps_group") or {}
    if relay_names and vg.get("name"):
        groups.append({"name": vg["name"], "type": vg.get("type", "select"), "proxies": list(relay_names)})
        target_members.append(vg["name"])

    return groups, target_members, unmatched


def rewrite_target_group(
    base: CommentedMap,
    group_name: str,
    members: list[str],
    group_type: str | None = None,
) -> None:
    """Rewrite an existing group (e.g., AI) to route exclusively through static egress groups."""
    groups = base.get("proxy-groups", []) or []
    grp = next((g for g in groups if g.get("name") == group_name), None)
    if grp is None:
        raise CompileError(f"rewrite_ai_group: group not found: {group_name}")
    grp["proxies"] = list(members)
    if group_type:
        grp["type"] = group_type


def remove_proxy_groups(base: CommentedMap, group_names: list[str]) -> dict[str, int]:
    """Delete specified proxy-groups and cascade-clean member references and matching rules."""
    drop = set(group_names)
    if not drop:
        return {}
    stats = {"groups_removed": 0, "group_refs_removed": 0, "rules_removed": 0}

    groups = base.get("proxy-groups", []) or []
    kept = []
    for g in groups:
        if g.get("name") in drop:
            stats["groups_removed"] += 1
            continue
        kept.append(g)
    for g in kept:
        members = g.get("proxies", []) or []
        new_members = [m for m in members if str(m) not in drop]
        if len(new_members) != len(members):
            stats["group_refs_removed"] += len(members) - len(new_members)
            g["proxies"] = new_members
    base["proxy-groups"] = kept

    rules = base.get("rules", []) or []
    new_rules = []
    for item in rules:
        parts = [p.strip() for p in str(item).split(",")]
        target = parts[2] if len(parts) >= 3 else (parts[1] if len(parts) == 2 else None)
        if target in drop:
            stats["rules_removed"] += 1
            continue
        new_rules.append(item)
    base["rules"] = new_rules
    return stats


def _rule_key(rule: str) -> tuple[str, str]:
    parts = [x.strip() for x in str(rule).split(",")]
    return (parts[0].upper(), parts[1].lower()) if len(parts) >= 2 else (parts[0].upper(), "")


def inject_custom_rules(base: CommentedMap, custom: dict[str, Any], base_name: str) -> None:
    """Prepend custom routing rules while skipping targets absent from compiled groups/proxies."""
    if not custom.get("enabled", True):
        return
    by_group: dict[str, list[str]] = copy.deepcopy(dict(custom.get("by_group", {}) or {}))
    prof = (custom.get("profile_specific", {}) or {}).get(base_name, {}) or {}
    for grp, suffixes in prof.items():
        by_group.setdefault(grp, [])
        for s in suffixes:
            if s not in by_group[grp]:
                by_group[grp].append(s)

    valid_targets = {str(g.get("name")) for g in (base.get("proxy-groups", []) or [])}
    valid_targets |= {str(p.get("name")) for p in (base.get("proxies", []) or [])}
    valid_targets |= {"DIRECT", "REJECT", "REJECT-DROP", "PASS"}

    candidates = [str(r).strip() for r in (custom.get("extra_rules") or [])]
    candidates += [f"DOMAIN-SUFFIX,{s},{grp}" for grp, suffixes in by_group.items() for s in suffixes]
    forced_rules: list[str] = []
    forced_keys: set[tuple[str, str]] = set()
    for r in candidates:
        k = _rule_key(r)
        if k in forced_keys:
            continue
        target = [x.strip() for x in r.split(",")][2] if r.count(",") >= 2 else ""
        if target not in valid_targets:
            print(f"[rules] skip missing target: {r}", file=sys.stderr)
            continue
        forced_rules.append(r)
        forced_keys.add(k)

    old_rules = base.get("rules", []) or []
    filtered_old = [item for item in old_rules if _rule_key(str(item)) not in forced_keys]
    base["rules"] = forced_rules + filtered_old


def inject_direct_ip_rules(base: CommentedMap, cfg: dict[str, Any]) -> list[str]:
    """Prepend `IP-CIDR,<ip>/<mask>,DIRECT,no-resolve` for numeric relay IPs to prevent tunnel loops."""
    cidrs: list[str] = []
    seen: set[str] = set()

    def add_cidr(c: str) -> None:
        if c not in seen:
            seen.add(c)
            cidrs.append(c)

    options = cfg.get("options", {}) or {}
    if options.get("auto_direct_vps_ips", True):
        for node in _relay_nodes_cfg(cfg):
            server = str(node.get("server", "")).strip()
            if not server:
                continue
            try:
                ip = ipaddress.ip_address(server)
            except ValueError:
                continue
            add_cidr(f"{server}/{32 if ip.version == 4 else 128}")

    custom = cfg.get("custom_rules", {}) or {}
    for entry in custom.get("direct_ips", []) or []:
        s = str(entry).strip()
        if not s:
            continue
        if "/" in s:
            try:
                net = ipaddress.ip_network(s, strict=False)
            except ValueError:
                continue
            add_cidr(str(net))
        else:
            try:
                ip = ipaddress.ip_address(s)
            except ValueError:
                continue
            add_cidr(f"{s}/{32 if ip.version == 4 else 128}")

    if not cidrs:
        return []

    rules = base.get("rules", []) or []
    cidr_set = set(cidrs)
    kept_rules = []
    for item in rules:
        parts = [p.strip() for p in str(item).split(",")]
        if (
            len(parts) >= 3
            and parts[0].upper() == "IP-CIDR"
            and parts[1] in cidr_set
            and parts[2].upper() == "DIRECT"
        ):
            continue
        kept_rules.append(item)

    desired = [f"IP-CIDR,{c},DIRECT,no-resolve" for c in cidrs]
    base["rules"] = desired + kept_rules
    return cidrs


def apply_dns_override(base: CommentedMap, cfg: dict[str, Any]) -> list[str]:
    """Replace flaky upstream DoH policies and nameservers with deterministic DNS config."""
    opts = cfg.get("dns_override") or {}
    dns = base.get("dns")
    if not opts.get("enabled") or not isinstance(dns, dict):
        return []
    changes: list[str] = []
    if opts.get("drop_nameserver_policy") and "nameserver-policy" in dns:
        n = len(dns["nameserver-policy"] or {})
        del dns["nameserver-policy"]
        changes.append(f"dropped {n} upstream nameserver-policy entries")
    nameservers = [str(x) for x in (opts.get("nameserver") or [])]
    if nameservers and list(dns.get("nameserver") or []) != nameservers:
        dns["nameserver"] = nameservers
        changes.append(f"set {len(nameservers)} public nameservers")
    proxy_nameservers = [str(x) for x in (opts.get("proxy_server_nameserver") or [])]
    if proxy_nameservers and list(dns.get("proxy-server-nameserver") or []) != proxy_nameservers:
        dns["proxy-server-nameserver"] = proxy_nameservers
        changes.append(f"set {len(proxy_nameservers)} proxy-server-nameservers")
    return changes


def apply_maintenance_overrides(base: CommentedMap, cfg: dict[str, Any]) -> list[str]:
    """Validate and apply post-cleanup maintenance overrides (hosts, process mode, DNS, rules)."""
    opts = cfg.get("maintenance_overrides")
    if opts is None:
        return []
    if not isinstance(opts, dict):
        raise CompileError("maintenance_overrides must be a mapping")
    enabled = opts.get("enabled", False)
    if not isinstance(enabled, bool):
        raise CompileError("maintenance_overrides.enabled must be a boolean")
    if not enabled:
        return []

    hosts = opts.get("hosts", {})
    dns_opts = opts.get("dns", {})
    if not isinstance(hosts, dict) or not isinstance(dns_opts, dict):
        raise CompileError("maintenance_overrides.hosts and dns must be mappings")
    policies = dns_opts.get("nameserver-policy", {})
    filters = dns_opts.get("fake-ip-filter", [])
    append_filters = dns_opts.get("fake-ip-filter-append", [])
    rules = opts.get("prepend_rules", [])
    if not isinstance(policies, dict):
        raise CompileError("maintenance_overrides.dns.nameserver-policy must be a mapping")

    for label, mapping in (("hosts", hosts), ("dns.nameserver-policy", policies)):
        for key, value in mapping.items():
            valid_key = isinstance(key, str) and bool(key.strip())
            values = value if isinstance(value, list) else [value]
            valid_value = bool(values) and all(isinstance(v, str) and v.strip() for v in values)
            if not valid_key or not valid_value:
                raise CompileError(
                    f"maintenance_overrides.{label} keys must be non-empty strings and values non-empty string(s)"
                )

    for label, items in (
        ("fake-ip-filter", filters),
        ("fake-ip-filter-append", append_filters),
        ("prepend_rules", rules),
    ):
        if not isinstance(items, list) or any(not isinstance(s, str) or not s.strip() for s in items):
            raise CompileError(f"maintenance_overrides.{label} must be a list of non-empty strings")

    process_mode = opts.get("find-process-mode")
    if process_mode is not None and (
        not isinstance(process_mode, str) or process_mode not in {"always", "strict", "off"}
    ):
        raise CompileError("maintenance_overrides.find-process-mode must be always/strict/off")

    changes: list[str] = []
    if hosts:
        existing = copy.deepcopy(dict(base.get("hosts") or {}))
        existing.update(copy.deepcopy(hosts))
        base["hosts"] = existing
        changes.append(f"hosts={len(hosts)}")
    if process_mode is not None:
        base["find-process-mode"] = process_mode
        changes.append("find-process-mode")
    if policies or "fake-ip-filter" in dns_opts or append_filters:
        dns = base.get("dns")
        if not isinstance(dns, dict):
            dns = CommentedMap()
            base["dns"] = dns
        if policies:
            existing_pol = copy.deepcopy(dict(dns.get("nameserver-policy") or {}))
            existing_pol.update(copy.deepcopy(policies))
            dns["nameserver-policy"] = existing_pol
            changes.append(f"nameserver-policy={len(policies)}")
        if "fake-ip-filter" in dns_opts or append_filters:
            existing_flt = (
                list(filters) if "fake-ip-filter" in dns_opts else list(dns.get("fake-ip-filter") or [])
            )
            for item in append_filters:
                if item not in existing_flt:
                    existing_flt.append(item)
            dns["fake-ip-filter"] = existing_flt
            changes.append(f"fake-ip-filter={len(existing_flt)}")
    if rules:
        prefix = list(dict.fromkeys(rules))
        prefix_set = set(prefix)
        base["rules"] = prefix + [r for r in (base.get("rules") or []) if str(r) not in prefix_set]
        changes.append(f"prepend_rules={len(prefix)}")
    return changes


def apply_local_proxy_port(base: CommentedMap, cfg: dict[str, Any]) -> str:
    """Normalize local mixed-port so local tools and probes connect deterministically."""
    port = cfg.get("local_proxy_port")
    if not port:
        return ""
    port = int(port)
    old = base.get("mixed-port")
    if old == port:
        return ""
    base["mixed-port"] = port
    return f"mixed-port {old} -> {port}"


def validate(
    base: CommentedMap,
    chain_prefix: str,
    egress_group_names: list[str],
    ai_group_name: str | None,
    ai_expected_members: list[str],
    fake_keywords: list[str],
    region_group_names: list[str] | None = None,
) -> None:
    """Verify compiled config has no dangling dialer-proxy refs, missing members, or fake node leaks."""
    name_index = _proxy_name_index(base)
    group_name_set = {str(g.get("name")) for g in (base.get("proxy-groups", []) or [])}

    for p in base.get("proxies", []) or []:
        nm = str(p.get("name", ""))
        if nm.startswith(chain_prefix):
            dp = p.get("dialer-proxy")
            if not dp or str(dp) not in name_index:
                raise ValidationError(f"chain node has dangling dialer-proxy: {nm} -> {dp}")

    groups = base.get("proxy-groups", []) or []
    for gname in egress_group_names:
        rg = next((g for g in groups if g.get("name") == gname), None)
        if rg is None:
            continue
        for m in rg.get("proxies", []) or []:
            ms = str(m)
            if ms in ("DIRECT", "REJECT"):
                continue
            if ms not in name_index:
                raise ValidationError(f"group '{gname}' member missing in proxies: {ms}")
            if is_fake_name(ms, fake_keywords):
                raise ValidationError(f"fake node leaked into group '{gname}': {ms}")

    for rname in region_group_names or []:
        rgrp = next((g for g in groups if g.get("name") == rname), None)
        if rgrp is None:
            continue
        members = list(rgrp.get("proxies", []) or [])
        if not members:
            raise ValidationError(f"region group '{rname}' must not have empty proxies")
        for m in members:
            ms = str(m)
            if ms not in name_index:
                raise ValidationError(f"region group '{rname}' member missing in proxies: {ms}")
            if is_fake_name(ms, fake_keywords):
                raise ValidationError(f"fake node leaked into region group '{rname}': {ms}")

    if ai_group_name:
        ai = next((g for g in groups if g.get("name") == ai_group_name), None)
        if ai is None:
            raise ValidationError(f"target group missing: {ai_group_name}")
        if list(ai.get("proxies", [])) != list(ai_expected_members):
            raise ValidationError(
                f"target group not rewritten as expected: got {list(ai.get('proxies', []))}, "
                f"want {list(ai_expected_members)}"
            )
        for m in ai_expected_members:
            if str(m) not in group_name_set:
                raise ValidationError(f"target group points to non-existent group: {m}")


def compile_profile(
    base: CommentedMap,
    cfg: dict[str, Any],
    *,
    base_dir: Path | None = None,
    verbose: bool = False,
) -> CompileSummary:
    """Compile a loaded base YAML profile in-place according to cfg."""
    options = cfg.get("options", {}) or {}
    fake_kw: list[str] = list(options.get("fake_node_keywords", _DEFAULT_FAKE_KEYWORDS))
    on_conflict = str(options.get("on_name_conflict", "error"))
    inputs = cfg["inputs"]
    resolved_base_dir = base_dir or cfg.get("_base_dir") or Path.cwd()

    base_real_names = set(real_proxy_names(base, fake_kw))
    base_chain_src = extract_group_real_members(
        base, inputs["base_chain_source_group"], base_real_names, fake_kw
    )
    if verbose:
        print(
            f"[base] {inputs.get('base_name', 'base')} real={len(base_real_names)} "
            f"chain_src={len(base_chain_src)}",
            file=sys.stderr,
        )

    extra_defs: list[dict[str, Any]] = []
    extra_chain_src: list[str] = []
    for ma in inputs.get("merge_airports", []) or []:
        ap_path = resolve_path(resolved_base_dir, ma["path"])
        with open(ap_path, "r", encoding="utf-8") as fh:
            upstream = pyyaml.safe_load(fh)
        real = filter_real_proxies(upstream, fake_kw)
        inc_mode = ma.get("include", "all")
        if inc_mode == "all":
            chosen = real
            chain_src_names = [str(p["name"]) for p in real]
        elif inc_mode == "ai_group_only":
            ai_grp_name = ma.get("ai_group", "AI")
            grp = next(
                (g for g in (upstream.get("proxy-groups", []) or []) if g.get("name") == ai_grp_name),
                None,
            )
            if grp is None:
                raise CompileError(f"{ma['name']}: ai group not found: {ai_grp_name}")
            real_name_set = {str(p["name"]) for p in real}
            chain_src_names = [str(m) for m in grp.get("proxies", []) if str(m) in real_name_set]
            chosen = [p for p in real if str(p["name"]) in set(chain_src_names)]
        else:
            raise CompileError(f"unknown include mode: {inc_mode}")
        extra_defs.extend(chosen)
        extra_chain_src.extend(chain_src_names)

    chain_prefix = str(cfg.get("chain_node_prefix", "StaticChain|"))
    purge_previous_generation(base, chain_prefix, managed_group_names(cfg))
    merged_proxy_names = merge_proxy_defs(base, extra_defs, on_conflict, source_label="merge")
    relay_names = add_relay_nodes(base, _relay_nodes_cfg(cfg), on_conflict)

    all_chain_src = base_chain_src + extra_chain_src
    name_index = _proxy_name_index(base)
    chain_nodes = build_chain_nodes(all_chain_src, cfg["residential_socks5"], chain_prefix, name_index)
    chain_names = [n["name"] for n in chain_nodes]
    for cn in chain_nodes:
        base["proxies"].append(cn)

    rg_cfg = _egress_group_cfg(cfg)
    split_cfg = rg_cfg.get("split", {}) or {}
    rw = cfg.get("rewrite_ai_group", {}) or {}

    if split_cfg.get("enabled"):
        groups, target_members, _ = build_split_groups(chain_nodes, relay_names, name_index, rg_cfg)
        for g in groups:
            upsert_group(base, g)
        egress_names = [g["name"] for g in groups]
        ai_expected = target_members
        if rw.get("enabled"):
            rewrite_target_group(base, rw["group_name"], target_members, rw.get("ai_type"))
    else:
        rg = build_egress_group(chain_names, relay_names, rg_cfg)
        upsert_group(base, rg)
        egress_names = [rg["name"]]
        point_to = rw.get("point_to_only", rg["name"])
        ai_expected = [point_to]
        if rw.get("enabled"):
            rewrite_target_group(base, rw["group_name"], [point_to], rw.get("ai_type"))

    # Execute base_groups BEFORE github_group so Selector groups inherit cleaned/merged members.
    base_group_changes = apply_base_groups(base, cfg, merged_proxy_names, fake_kw)

    github_group = build_selector_group(base, cfg.get("github_group", {}) or {})
    if github_group:
        upsert_group(base, github_group)

    remove_groups = options.get("remove_groups", []) or []
    removed_stats = remove_proxy_groups(base, remove_groups) if remove_groups else {}

    inject_custom_rules(base, cfg.get("custom_rules", {}) or {}, str(inputs.get("base_name", "")))
    direct_cidrs = inject_direct_ip_rules(base, cfg)

    validate(
        base,
        chain_prefix=chain_prefix,
        egress_group_names=egress_names,
        ai_group_name=rw["group_name"] if rw.get("enabled") else None,
        ai_expected_members=ai_expected,
        fake_keywords=fake_kw,
        region_group_names=_configured_region_group_names(cfg),
    )

    dns_section = base.get("dns")
    if isinstance(dns_section, dict):
        nsp = dns_section.get("nameserver-policy")
        if isinstance(nsp, dict):
            for k, v in list(nsp.items()):
                if isinstance(v, list) and v:
                    nsp[k] = v[0]

    dns_changes = apply_dns_override(base, cfg)
    port_change = apply_local_proxy_port(base, cfg)
    maintenance_changes = apply_maintenance_overrides(base, cfg)

    return CompileSummary(
        base_real=len(base_real_names),
        base_chain_src=len(base_chain_src),
        extra_chain_src=len(extra_chain_src),
        chain_nodes=len(chain_nodes),
        relay_nodes=len(relay_names),
        total_proxies=len(base.get("proxies", []) or []),
        egress_groups=egress_names,
        base_group_changes=base_group_changes,
        github_group=github_group["name"] if github_group else None,
        github_group_type=github_group["type"] if github_group else None,
        direct_cidrs=direct_cidrs,
        dns_changes=dns_changes,
        port_change=port_change,
        maintenance_changes=maintenance_changes,
        removed_stats=removed_stats,
    )


def compile_config(
    config_path: Path,
    *,
    dry_run: bool = False,
    verbose: bool = False,
    no_reload: bool = False,
) -> CompileSummary:
    """Load compiler specification from disk, compile base profile, and write output unless dry_run."""
    cfg = load_config(config_path)
    base_dir: Path = cfg["_base_dir"]
    base_path = resolve_path(base_dir, cfg["inputs"]["base_airport"])
    base = load_yaml_rt(base_path)
    summary = compile_profile(base, cfg, base_dir=base_dir, verbose=verbose)
    summary.dry_run = dry_run

    out_cfg = cfg.get("output") or {}
    if not dry_run and out_cfg.get("path"):
        out_path = resolve_path_for_output(base_dir, out_cfg["path"])
        dump_yaml_rt(base, out_path, overwrite=bool(out_cfg.get("overwrite", True)))
        summary.output_path = str(out_path)
        try:
            summary.delivery_actions = deliver_output(out_path, out_cfg, no_reload=no_reload)
        except DeliveryError as exc:
            raise CompileError(str(exc)) from exc
    elif out_cfg.get("path"):
        summary.output_path = str(resolve_path_for_output(base_dir, out_cfg["path"]))
    return summary
