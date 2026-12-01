# ADR-002: Protocol-Stage Attribution, Hysteresis & ACK-Gated Alerting

## Context

Naively pinging every component in a proxy chain and alerting on every failure creates severe alert fatigue:

1. **Asymmetric Path False Positives**: Probing a fixed upstream SOCKS5 exit *directly* from a local machine traverses a different network path than the multi-hop chained tunnel used by real traffic.
   - In an observed **2-day production replay**, the direct exit probe failed **111 times**, yet in **69 of those rounds** the end-to-end AI path through the chained tunnel was completely healthy. Alerting on all checks produced **8 false outage notifications** instead of **1 genuine outage**.
2. **Swallowed Transitions on Alert Failure**: Advancing a monitor's state from `up` to `down` before the webhook gateway confirms receipt causes silent alert loss if the notification itself hits a transient error or gets routed through the broken proxy.

## Decision

1. **Split Checks into Alerting vs. Silent Diagnostic Telemetry (`alert: true | false`)**:
   - End-to-end checks (`local-proxy`, `ai-chain`) gate outage transitions.
   - Direct hop probes (`static-exit`, `relay-entry`) always run, persist latency/stage metrics, and appear in the dashboard and outage cards for instant root-cause triage — without paging independently.
2. **Stage-Attributed Raw Socket Probing (`checks.py`)**:
   - RFC 1928 SOCKS5 checks track exact failure phase: `connect` (TCP/DNS) -> `auth` (method negotiation/credentials) -> `request` (`CONNECT` reply) -> `data` (TLS/HTTP response).
   - Over **50,985 consecutive production rounds** (~52 days), **4,132** raw component failures converged cleanly into **46** actionable `down`/`up` transitions.
3. **Dual-Threshold Hysteresis & ACK-Gated State Machine (`state.py` & `notifier.py`)**:
   - Requires `fail_threshold` (default 3) consecutive failures to declare `down`, and `recover_threshold` (default 2) consecutive passes to declare `up`.
   - Webhook requests force `session.trust_env = False` so alerts bypass the monitored proxy.
   - State is persisted atomically **only after** delivery confirmation (e.g., Feishu `code == 0` or HTTP `2xx`); failed deliveries hold state so the next round retries automatically.

## Consequences

- False-positive pages are virtually eliminated while preserving high-resolution latency (P95) and stage-failure telemetry in `rounds.jsonl`.
