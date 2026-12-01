"""Protocol-level egress health probes, hysteresis alerting, and zero-CDN dashboard."""

from .checks import Check, CheckError, CheckResult, ProbeConfig, ProbeSettings, load_probe_config
from .notifier import send_alert
from .state import State, append_round, evaluate_once, write_health_snapshot

__all__ = [
    "Check",
    "CheckError",
    "CheckResult",
    "ProbeConfig",
    "ProbeSettings",
    "State",
    "append_round",
    "evaluate_once",
    "load_probe_config",
    "send_alert",
    "write_health_snapshot",
]
