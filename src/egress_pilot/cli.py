"""Unified command-line interface for EgressPilot."""
from __future__ import annotations

import argparse
import json
import os
import sys
from pathlib import Path

from . import __version__
from .compiler.engine import CompileError, compile_config
from .diagnose import (
    DEFAULT_CONTROLLER,
    DEFAULT_PROXY,
    DEFAULT_TIMEOUT,
    format_json_report,
    format_text_report,
    run_diagnosis,
)
from .failover import controller as failover_controller
from .failover import diagnostics as failover_diag
from .failover import runner as failover_runner
from .probe import dashboard as probe_dashboard
from .probe import runner as probe_runner
from .sync import (
    DEFAULT_BACKUPS_DIR,
    DEFAULT_RAW_DIR,
    DEFAULT_STORE_FILE,
    BusyError,
    NotFoundError,
    ValidationError,
    check_all_subscriptions,
    check_and_apply_subscription,
    list_subscriptions_payload,
)


def _load_dotenv(path: Path) -> None:
    if not path.exists():
        return
    for raw in path.read_text(encoding="utf-8").splitlines():
        line = raw.strip()
        if not line or line.startswith("#") or "=" not in line:
            continue
        key, _, value = line.partition("=")
        key = key.strip()
        value = value.strip().strip('"').strip("'")
        if key:
            os.environ.setdefault(key, value)


def _cmd_compile(args: argparse.Namespace) -> int:
    try:
        summary = compile_config(
            Path(args.config),
            dry_run=args.dry_run,
            verbose=args.verbose,
            no_reload=args.no_reload,
        )
    except CompileError as exc:
        print(f"[ERROR] {type(exc).__name__}: {exc}", file=sys.stderr)
        return 2

    print(
        f"[summary] base_real={summary.base_real} base_chain_src={summary.base_chain_src} "
        f"extra_chain_src={summary.extra_chain_src} chain_nodes={summary.chain_nodes} "
        f"relay_nodes={summary.relay_nodes} egress_groups={summary.egress_groups} "
        f"total_proxies={summary.total_proxies}"
    )
    if summary.base_group_changes:
        print(f"[base-groups] {'; '.join(summary.base_group_changes)}")
    if summary.github_group:
        print(f"[group] {summary.github_group} ({summary.github_group_type})")
    if summary.direct_cidrs:
        print(f"[summary] direct_ip_rules={summary.direct_cidrs}")
    if summary.dns_changes:
        print(f"[dns] {'; '.join(summary.dns_changes)}")
    if summary.port_change:
        print(f"[port] {summary.port_change}")
    if summary.maintenance_changes:
        print(f"[maintenance] {'; '.join(summary.maintenance_changes)}")
    if summary.dry_run:
        print(f"[dry-run] validated without writing ({summary.output_path})")
    elif summary.output_path:
        print(f"[ok] wrote {summary.output_path}")
        for action in summary.delivery_actions:
            print(f"[deliver] {action}")
    return 0


def _cmd_diagnose(args: argparse.Namespace) -> int:
    if args.timeout <= 0:
        print("[ERROR] --timeout must be > 0", file=sys.stderr)
        return 2
    config_path = Path(os.path.expanduser(args.config)) if args.config else None
    logs_dir = Path(os.path.expanduser(args.logs_dir)) if args.logs_dir else None
    try:
        report = run_diagnosis(
            target=args.target,
            doctor=args.doctor,
            secret=args.secret,
            controller=args.controller,
            proxy=args.proxy,
            config_path=config_path,
            logs_dir=logs_dir,
            timeout=args.timeout,
        )
    except ValueError as exc:
        print(f"[ERROR] {exc}", file=sys.stderr)
        return 2

    if args.as_json:
        print(format_json_report(report))
    else:
        print(format_text_report(report))
    return 0


def _cmd_probe(args: argparse.Namespace) -> int:
    mode = "loop"
    if args.once:
        mode = "once"
    elif args.status:
        mode = "status"
    elif args.reset:
        mode = "reset"
    return probe_runner.run_probe(
        Path(args.config),
        mode=mode,
        dry_run=args.dry_run,
        interval=args.interval,
        verbose=args.verbose,
    )


def _cmd_dashboard(args: argparse.Namespace) -> int:
    return probe_dashboard.serve_dashboard(
        host=args.host,
        port=args.port,
        config_path=Path(args.config) if args.config else None,
        state_dir=Path(args.state_dir) if args.state_dir else None,
        failover_log_dir=Path(args.failover_log_dir) if args.failover_log_dir else None,
        subscriptions_file=Path(os.path.expanduser(args.subscriptions_file)) if args.subscriptions_file else None,
        raw_dir=Path(os.path.expanduser(args.raw_dir)) if args.raw_dir else None,
        compiler_config=Path(os.path.expanduser(args.compiler_config)) if args.compiler_config else None,
    )


def _sanitize_subscription_for_cli(item: dict) -> dict:
    clean = dict(item)
    url = str(clean.pop("subscription_url", "") or "").strip()
    clean["has_subscription_url"] = bool(url)
    return clean


def _cmd_sync_list(args: argparse.Namespace) -> int:
    store_file = Path(os.path.expanduser(args.store)) if args.store else DEFAULT_STORE_FILE
    raw_dir = Path(os.path.expanduser(args.raw_dir)) if args.raw_dir else DEFAULT_RAW_DIR
    payload = list_subscriptions_payload(
        store_file=store_file,
        raw_dir=raw_dir,
        interface_override=args.interface,
    )
    sanitized = dict(payload)
    sanitized["subscriptions"] = [_sanitize_subscription_for_cli(s) for s in payload.get("subscriptions", [])]

    if args.as_json:
        print(json.dumps(sanitized, ensure_ascii=False, indent=2))
        return 0

    iface = sanitized.get("interface") or f"undetected ({sanitized.get('interface_error') or 'unknown'})"
    print(f"Physical egress interface: {iface}")
    subs = sanitized["subscriptions"]
    if not subs:
        print(f"No subscriptions configured in {store_file}")
        return 0
    for item in subs:
        lc = item.get("last_check") or {}
        st = lc.get("status") or "never"
        enabled = "enabled" if item.get("enabled", True) else "disabled"
        url_state = "url:set" if item.get("has_subscription_url") else "url:empty"
        print(f"- {item.get('id')} ({item.get('name')}) [{item.get('role')}, {enabled}, {url_state}] last={st}")
    return 0


def _cmd_sync_check(args: argparse.Namespace) -> int:
    if not args.sub_id and not args.check_all:
        print("[ERROR] specify either --id <subscription-id> or --all", file=sys.stderr)
        return 2
    store_file = Path(os.path.expanduser(args.store)) if args.store else DEFAULT_STORE_FILE
    raw_dir = Path(os.path.expanduser(args.raw_dir)) if args.raw_dir else DEFAULT_RAW_DIR
    backups_dir = Path(os.path.expanduser(args.backups_dir)) if args.backups_dir else DEFAULT_BACKUPS_DIR
    compiler_config = Path(os.path.expanduser(args.compiler_config)) if args.compiler_config else None
    mode = "check_only" if args.dry_run else ("force_regenerate" if args.force else "apply")

    try:
        if args.check_all:
            result = check_all_subscriptions(
                mode=mode,
                store_file=store_file,
                raw_dir=raw_dir,
                backups_dir=backups_dir,
                compiler_config=compiler_config,
                interface_override=args.interface,
            )
            results_list = result.get("results", [])
        else:
            result = check_and_apply_subscription(
                args.sub_id,
                mode=mode,
                store_file=store_file,
                raw_dir=raw_dir,
                backups_dir=backups_dir,
                compiler_config=compiler_config,
                interface_override=args.interface,
            )
            results_list = [result]
    except BusyError as exc:
        print(f"[BUSY] {exc}", file=sys.stderr)
        return 3
    except (NotFoundError, ValidationError) as exc:
        print(f"[ERROR] {exc}", file=sys.stderr)
        return 2

    if args.as_json:
        print(json.dumps(result, ensure_ascii=False, indent=2))
    else:
        for r in results_list:
            diff = r.get("diff") or {}
            diff_txt = (
                f" (+{diff.get('added_count', 0)}/-{diff.get('removed_count', 0)}/~{diff.get('changed_count', 0)})"
                if diff
                else ""
            )
            probe = r.get("probe") or {}
            probe_txt = (
                f" probe={probe.get('reachable', 0)}/{probe.get('total', 0)} ({probe.get('bind_mode', 'n/a')})"
                if probe
                else ""
            )
            print(f"[{r.get('status')}] {r.get('subscription_id')}: {r.get('message', '')}{diff_txt}{probe_txt}")

    has_failure = any(r.get("status") in ("fetch_failed", "suspected_expired") for r in results_list)
    return 1 if has_failure else 0


def _cmd_demo(args: argparse.Namespace) -> int:
    return probe_runner.run_demo(host=args.host, port=args.port, once=args.once)


def _cmd_switch(_args: argparse.Namespace) -> int:
    code, _kind = failover_controller.perform_switch()
    if code == 0:
        failover_diag.append_activity("switch_success", "external", 0, 0)
    else:
        failover_diag.append_activity("switch_failure", "external", 0, code)
    return code


def _cmd_wrap(args: argparse.Namespace) -> int:
    argv = list(args.args)
    if argv[:1] == ["--"]:
        argv = argv[1:]
    return failover_runner.wrap_command(args.tool, argv)


def _cmd_status(args: argparse.Namespace) -> int:
    log_dir = Path(args.log_dir) if args.log_dir else failover_diag.default_log_dir()
    print(failover_diag.format_status(log_dir))
    return 0


def _cmd_install_shims(args: argparse.Namespace) -> int:
    actions = failover_runner.install_shims(
        Path(args.bin_dir).expanduser(),
        executable=args.executable,
        uninstall=args.uninstall,
    )
    for line in actions:
        print(line)
    return 0


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="egress-pilot",
        description="Zero-SPOF multi-hop egress compiler, protocol health probe, and safe CLI failover toolkit",
    )
    parser.add_argument("--version", action="version", version=f"%(prog)s {__version__}")
    parser.add_argument("--env-file", default=".env", help="Optional .env file to load (default: .env)")
    sub = parser.add_subparsers(dest="command", required=True)

    p_compile = sub.add_parser("compile", help="Compile and validate multi-hop chain & selector YAML")
    p_compile.add_argument("--config", required=True, help="Path to compiler YAML spec")
    p_compile.add_argument("--dry-run", action="store_true", help="Validate without writing output")
    p_compile.add_argument("--no-reload", action="store_true", help="Skip optional client reload hooks after delivery")
    p_compile.add_argument("-v", "--verbose", action="store_true")
    p_compile.set_defaults(func=_cmd_compile)

    p_diag = sub.add_parser(
        "diagnose",
        help="Read-only full-chain network triage and TUN x Tailscale conflict doctor",
    )
    p_diag.add_argument("target", nargs="?", default=None, help="Optional domain or URL to triage")
    p_diag.add_argument("--doctor", action="store_true", help="Run TUN x Tailscale route and config conflict check")
    p_diag.add_argument("--json", action="store_true", dest="as_json", help="Emit machine-readable JSON output")
    p_diag.add_argument("--controller", default=DEFAULT_CONTROLLER, help=f"Controller base URL (default: {DEFAULT_CONTROLLER})")
    p_diag.add_argument("--proxy", default=DEFAULT_PROXY, help=f"Local proxy URL (default: {DEFAULT_PROXY})")
    p_diag.add_argument("--secret", default=None, help="Optional Controller Bearer secret")
    p_diag.add_argument("--config", default=None, help="Optional Clash/Mihomo/Stash config.yaml path")
    p_diag.add_argument("--logs-dir", default=None, help="Optional client logs directory")
    p_diag.add_argument("--timeout", type=float, default=DEFAULT_TIMEOUT, help=f"Per-request timeout seconds (default: {DEFAULT_TIMEOUT:g})")
    p_diag.set_defaults(func=_cmd_diagnose)

    p_probe = sub.add_parser("probe", help="Run protocol-level health checks with hysteresis alerting")
    p_probe.add_argument("--config", required=True, help="Path to targets YAML")
    p_mode = p_probe.add_mutually_exclusive_group()
    p_mode.add_argument("--loop", action="store_true", help="Run continuously (default)")
    p_mode.add_argument("--once", action="store_true", help="Run one round and exit")
    p_mode.add_argument("--status", action="store_true", help="Print current probe state and exit")
    p_mode.add_argument("--reset", action="store_true", help="Remove persisted state file and exit")
    p_probe.add_argument("--dry-run", action="store_true", help="Run once without sending alerts or writing state")
    p_probe.add_argument("--interval", type=int, default=None, help="Override interval seconds")
    p_probe.add_argument("-v", "--verbose", action="store_true")
    p_probe.set_defaults(func=_cmd_probe)

    p_dash = sub.add_parser("dashboard", help="Serve zero-CDN observability dashboard")
    p_dash.add_argument("--config", default=None, help="Optional targets YAML")
    p_dash.add_argument("--state-dir", default=None, help="Override probe state directory")
    p_dash.add_argument("--failover-log-dir", default=None, help="Optional failover log directory")
    p_dash.add_argument("--subscriptions-file", default=None, help="Optional subscriptions metadata JSON path")
    p_dash.add_argument("--raw-dir", default=None, help="Optional raw subscription YAML directory")
    p_dash.add_argument("--compiler-config", default=None, help="Optional compiler YAML to recompile on apply")
    p_dash.add_argument("--host", default="127.0.0.1")
    p_dash.add_argument("--port", type=int, default=probe_dashboard.DEFAULT_PORT)
    p_dash.set_defaults(func=_cmd_dashboard)

    p_sync = sub.add_parser(
        "sync",
        help="TUN-bypass physical-NIC subscription fetcher, semantic node diff, and safe recompile",
    )
    sync_sub = p_sync.add_subparsers(dest="sync_command", required=True)

    p_sync_list = sync_sub.add_parser("list", help="List configured upstream subscriptions")
    p_sync_list.add_argument("--store", default=None, help="Path to subscriptions metadata JSON")
    p_sync_list.add_argument("--raw-dir", default=None, help="Directory storing raw subscription YAML files")
    p_sync_list.add_argument("--interface", default=None, help="Override physical egress network interface")
    p_sync_list.add_argument("--json", action="store_true", dest="as_json", help="Emit machine-readable JSON output")
    p_sync_list.set_defaults(func=_cmd_sync_list)

    p_sync_check = sync_sub.add_parser("check", help="Check (and optionally apply/recompile) upstream subscriptions")
    p_sync_target = p_sync_check.add_mutually_exclusive_group(required=True)
    p_sync_target.add_argument("--id", dest="sub_id", default=None, help="Subscription ID to check")
    p_sync_target.add_argument("--all", dest="check_all", action="store_true", help="Check all enabled subscriptions")
    p_sync_check.add_argument("--store", default=None, help="Path to subscriptions metadata JSON")
    p_sync_check.add_argument("--raw-dir", default=None, help="Directory storing raw subscription YAML files")
    p_sync_check.add_argument("--backups-dir", default=None, help="Directory storing raw YAML backups")
    p_sync_check.add_argument("--compiler-config", default=None, help="Optional compiler YAML to run on apply")
    p_sync_check.add_argument("--interface", default=None, help="Override physical egress network interface")
    p_sync_check.add_argument("--dry-run", action="store_true", help="Check only; do not write local files or recompile")
    p_sync_check.add_argument("--force", action="store_true", help="Force write and recompile even when unchanged")
    p_sync_check.add_argument("--json", action="store_true", dest="as_json", help="Emit machine-readable JSON output")
    p_sync_check.set_defaults(func=_cmd_sync_check)

    p_demo = sub.add_parser("demo", help="Launch self-contained local mock demo + dashboard")
    p_demo.add_argument("--host", default="127.0.0.1")
    p_demo.add_argument("--port", type=int, default=probe_dashboard.DEFAULT_PORT)
    p_demo.add_argument("--once", action="store_true", help="Run seeded probe verification and exit")
    p_demo.set_defaults(func=_cmd_demo)

    p_switch = sub.add_parser("switch", help="Safely rotate the configured Selector group")
    p_switch.set_defaults(func=_cmd_switch)

    p_wrap = sub.add_parser("wrap", help="Run git/gh/brew with idempotency-safe failover")
    p_wrap.add_argument("tool", choices=failover_runner.SHIM_NAMES)
    p_wrap.add_argument("args", nargs=argparse.REMAINDER)
    p_wrap.set_defaults(func=_cmd_wrap)

    p_status = sub.add_parser("status", help="Summarize sanitized CLI failover telemetry")
    p_status.add_argument("--log-dir", default=None)
    p_status.set_defaults(func=_cmd_status)

    p_shims = sub.add_parser("install-shims", help="Install or uninstall PATH shims for git/gh/brew")
    p_shims.add_argument("--bin-dir", default="~/.local/bin")
    p_shims.add_argument("--executable", default=None)
    p_shims.add_argument("--uninstall", action="store_true")
    p_shims.set_defaults(func=_cmd_install_shims)

    return parser


def main(argv: list[str] | None = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)
    _load_dotenv(Path(args.env_file))
    return int(args.func(args))


if __name__ == "__main__":
    raise SystemExit(main())
