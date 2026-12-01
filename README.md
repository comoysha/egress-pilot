# EgressPilot

> **Zero-SPOF multi-hop egress compiler, protocol-level health probe & SLA dashboard, and idempotency-safe Git/GH/Brew failover toolkit.**

[简体中文说明](README.zh-CN.md) · [Architecture](docs/architecture.md) · [ADR-001: Zero-SPOF Chaining](docs/adr-001-chain-without-spof.md) · [ADR-002: Probe Noise Reduction](docs/adr-002-probe-noise-reduction.md) · [ADR-003: Safe CLI Failover](docs/adr-003-safe-cli-failover.md)

---

## Why EgressPilot Exists

Modern cross-border developer and AI engineering workflows hit two recurring infrastructure failure modes:

1. **Unstable / Flagged AI API Egress**: Shared datacenter exit IPs trigger strict anti-abuse blocks, while a naive self-hosted single-VPS relay creates a Single Point of Failure (SPOF) and poor latency.
2. **Flaky Developer CLI Transport (`git` / `gh` / `brew`)**: Transient TCP/TLS drops stall clones, fetches, and background coding agents — yet blind retries or automatic speed-testing groups break non-idempotent writes (`git push`, `gh api` POST) or thrash active connections.

**EgressPilot** solves both in one unified engineering toolkit:

- **Compile (`egress-pilot compile`)**: Compiles upstream Mihomo/Clash YAML subscriptions into a zero-SPOF **Multi-Hop Fixed Egress Pool** (`dialer-proxy` over multi-region transit nodes) alongside a deterministic **Manual `Selector` Group** for GitHub traffic — automatically injecting anti-loop `IP-CIDR` direct rules, isolating broken upstream DoH policies, and validating zero dangling references before output.
- **Observe (`egress-pilot probe` & `dashboard`)**: Runs raw-socket RFC 1928 SOCKS5, HTTP-proxy, HTTP, and TCP probes with stage-attributed diagnostics (`connect / auth / request / data`), dual-threshold hysteresis debouncing, ACK-gated alerts (Feishu/Slack/Discord/Generic Webhook), latency P95 / SLA tracking, and a zero-CDN SVG dashboard.
- **Heal (`egress-pilot wrap` / `install-shims`)**: Wraps `git`, `gh`, and `brew` with remote target detection, strict read vs. write idempotency boundaries, `401/403/429` circuit breakers, `flock` + cooldown concurrency locks, probe-health-aware node selection, and `0600` sanitized diagnostics.

---

## 3-Minute Quickstart (Zero Real Credentials Required)

### Option A: Local Python (3.11+)

```bash
git clone https://github.com/comoysha/egress-pilot.git
cd egress-pilot
python3 -m pip install -e .

# 1. Dry-run the declarative profile compiler on synthetic fixtures
egress-pilot compile --config examples/compiler.example.yaml --dry-run

# 2. Run the self-contained demo (local mock HTTP + RFC 1928 SOCKS5 servers + seeded history)
egress-pilot demo --once

# 3. Launch the interactive dashboard at http://127.0.0.1:8793
egress-pilot demo
```

### Option B: Docker Compose

```bash
docker compose up --build
# Open http://127.0.0.1:8793
```

---

## Architecture Overview

```mermaid
flowchart LR
  C["YAML Compiler (compile)"] -->|"Static-Chain (dialer-proxy) + Manual Selector"| Core["Mihomo / Clash / Stash Core"]
  P["Protocol Probe Engine (probe)"] -->|"health.json (unhealthy nodes)"| F["Safe CLI Failover (wrap / switch)"]
  P -->|"rounds.jsonl + state.json"| D["Zero-CDN Dashboard (:8793)"]
  P -->|"ACK-gated transitions"| W["Feishu / Slack / Discord / Webhook"]
  F -->|"0600 diagnostics + activity.tsv"| D
  F -->|"Selector PUT /proxies/group"| Core
```

See [docs/architecture.md](docs/architecture.md) for detailed component boundaries and data flow.

---

## Core Modules & Commands

| Command | Purpose | Key Safety Invariant |
| --- | --- | --- |
| `egress-pilot compile --config ...` | AST-preserving YAML compilation & validation | Fails fast on dangling `dialer-proxy` or fake metadata nodes; prepends `IP-CIDR` `DIRECT` rules to prevent tunnel loops |
| `egress-pilot probe --config ...` | Config-driven `tcp` / `http` / `http_proxy` / `socks5_http` / `cmd` checks | Advances state **only** after webhook ACK confirmation; separates alerting paths from silent diagnostics |
| `egress-pilot dashboard` | Lightweight `ThreadingHTTPServer` serving `/` and `/api/data` | Works offline (zero CDN assets); computes SLA %, P95 latency, failure stage breakdown, and CLI failover metrics |
| `egress-pilot demo` | Spins up local mock HTTP + SOCKS5 targets & seeded telemetry | Runs completely offline without modifying system proxy settings |
| `egress-pilot wrap <tool> ...` | Safe failover wrapper for `git`, `gh`, `brew` | Never replays non-idempotent writes (`push`, implicit POST `gh api -f`, existing `clone` dest); stops on `401/403/429` |
| `egress-pilot install-shims` | Installs reversible `PATH` shims with `<tool>.pre-egress-pilot` backups | Recursion guard (`EGRESS_PILOT_ACTIVE` + marker check) prevents infinite loops |
| `egress-pilot status` | Summarizes sanitized TSV telemetry | Never logs URLs, CLI arguments, node names, or credentials |

---

## Production Baseline (Anonymized Telemetry)

Before distilling and sanitizing this toolkit into a standalone public project, its underlying subsystems ran continuously in daily production:

- **Probe & Noise Reduction**: **50,985 consecutive rounds** over ~52 days captured **4,132** individual check failures (`2,913` on direct exit probe alone), converged via hysteresis & end-to-end alert gating into **46** accurate outage/recovery transitions. In a verified 2-day replay (`111` direct-probe failures where `69` had healthy end-to-end traffic), false-positive outage alerts dropped from **8 to 1**.
- **CLI Safe Failover**: Over 22 days of daily engineering and multi-agent usage, recorded **58,347** zero-overhead first-try successes and **1,711** Selector node rotations with **0** controller switch failures, while cleanly blocking rate-limit (`429`) and uncertain write replays.

---

## License

MIT License — see [LICENSE](LICENSE).
