# EgressPilot v2.0 Architecture

## 1. Five-Ring Closed Loop

EgressPilot v2.0 organizes developer egress reliability into **five decoupled rings** that communicate exclusively through atomic local files (YAML / JSON / TSV) and read-only HTTP APIs — requiring zero external databases or cloud control planes:

```mermaid
flowchart TB
  subgraph Compile["1. Declarative Compile & Atomic Delivery (compiler)"]
    Base["Multi-Upstream Subscriptions"] --> Engine["compiler.engine<br/>base_groups · region_auto_groups<br/>Static-Chain · GitHub Selector · maintenance_overrides"]
    Spec["compiler.yaml"] --> Engine
    Engine --> Delivery["compiler.delivery<br/>atomic os.replace / macOS NSFileCoordinator<br/>tolerant copy_to · optional reload"]
    Delivery --> Profile["Compiled Mihomo / Clash / Stash Profile"]
  end

  subgraph Sync["2. TUN-Bypass Subscription Engine (sync)"]
    SyncCLI["egress-pilot sync list / check"] --> Net["sync.network<br/>Physical NIC detection · Pure-IP DoH<br/>curl --noproxy '*' --interface --resolve<br/>IP_BOUND_IF / SO_BINDTODEVICE TCP RTT"]
    Net --> DiffStore["sync.diff + sync.store<br/>Semantic node diff · 4-state verdict<br/>0600 store · in-process lock"]
    DiffStore -->|"updated / force_regenerate"| Engine
  end

  subgraph Core["Local Proxy Runtime"]
    Profile --> ProxyCore["Mihomo / Clash / Stash Core"]
    ProxyCore -->|"Static-Chain group"| FixedExit["Fixed Egress (dialer-proxy)"]
    ProxyCore -->|"Manual Selector group"| Pool["Multi-Region Transit Pool"]
  end

  subgraph Observe["3. Protocol Probe & Zero-CDN Dashboard (probe)"]
    Targets["targets.yaml"] --> Probe["probe.runner / checks"]
    Probe -->|"RFC 1928 SOCKS5 / HTTP / TCP"| FixedExit
    Probe -->|"http_proxy"| ProxyCore
    Probe -->|"rounds.jsonl + state.json"| Dash["probe.dashboard (:8793)<br/>Probe & Failover + Mobile Subscriptions Tab"]
    Probe -->|"ACK-gated webhook"| Alerts["Feishu / Slack / Discord / Generic"]
    Probe -->|"atomic health.json"| Bridge["unhealthy_nodes"]
    Dash -.->|"/api/subscriptions/*"| DiffStore
  end

  subgraph Diagnose["4. Read-Only Full-Chain Triage (diagnose)"]
    Diag["diagnose.engine + diagnose.doctor<br/>urllib ProxyHandler({}) · read-only · zero secret echo"] -->|"GET /proxies & /rules"| ProxyCore
    Diag -->|"netstat / ip route"| OSRoutes["Host IPv4 Route Table<br/>(100.64.0.0/10 TUN x Tailscale check)"]
    Diag -->|"--json (schema_version 1.0)"| Agents["Humans & AI Coding Agents"]
  end

  subgraph Failover["5. Idempotency-Safe CLI Failover (failover)"]
    CLI["git / gh / brew invocation"] --> Wrap["failover.runner"]
    Wrap --> Policy["failover.policy + git_probe + brew_tap"]
    Policy -->|"retryable network error"| Ctrl["failover.controller"]
    Bridge -.->|"deprioritize unhealthy"| Ctrl
    Ctrl -->|"flock + cooldown + Selector guard"| ProxyCore
    Wrap -->|"0600 diagnostics + activity.tsv"| Dash
  end
```

---

## 2. Module Contracts & Boundaries

| Ring | Package | Inputs | Outputs / Contracts | Side-Effect Guarantee |
| --- | --- | --- | --- | --- |
| **1. Compile** | `egress_pilot.compiler` | `compiler.yaml`, base + merged subscription YAMLs | Validated Mihomo/Clash/Stash profile, atomic `copy_to` delivery, optional reload | Fails validation before touching disk; `--dry-run` writes nothing; `--no-reload` skips reload hooks |
| **2. Sync** | `egress_pilot.sync` | `subscriptions.json` (`0600`), raw subscription dir, optional `compiler.yaml` | Four-state verdict (`updated` / `unchanged` / `suspected_expired` / `fetch_failed`), semantic node diff, sampled physical-NIC TCP RTT, optional recompile | Strictly bypasses TUN & system proxies; `--dry-run` is read-only; serializes writes via concurrency lock (`BusyError`) |
| **3. Observe** | `egress_pilot.probe` | `targets.yaml`, optional `subscriptions.json` & failover logs | `rounds.jsonl`, `state.json`, atomic `health.json`, ACK-gated webhooks, zero-CDN HTTP dashboard (`:8793`) | Direct probes default to `alert: false`; state advances only after webhook ACK |
| **4. Diagnose** | `egress_pilot.diagnose` | Optional target URL/domain, Controller API, local `config.yaml`, logs dir, OS routing table | Human-readable report or stable `--json` (`schema_version: "1.0"`, `read_only: true`) | **100% read-only**: never mutates configs or switches proxy groups; never echoes Controller secrets |
| **5. Failover** | `egress_pilot.failover` | Wrapped `git`/`gh`/`brew` argv, `health.json`, Controller API | Exit code passthrough, `activity.tsv`, sanitized `0600` diagnostics | Only mutates verified manual `Selector` groups under `flock` + cooldown; stops on `401/403/429` and post-connect writes |

---

## 3. Core Design Principles

1. **Zero Secret Leakage by Structure**: Compiler configs, runtime `.env`, `subscriptions.json` (`0600`), `state/`, and `logs/` stay strictly local. Public examples, tests, and ADRs exclusively use RFC 5737 TEST-NET IP ranges (`192.0.2.0/24`, `198.51.100.0/24`, `203.0.113.0/24`) and `.invalid` domains, enforced by `tests/test_privacy_hygiene.py`.
2. **Cross-Platform Graceful Degradation**: macOS-specific features (`NSFileCoordinator`, Stash config-folder detection, menu-bar reload, `IP_BOUND_IF`, `netstat -rn -f inet`) are strictly guarded by `sys.platform == "darwin"` with clean Linux equivalents (`os.replace`, `SO_BINDTODEVICE` with `unbound_fallback`, `ip -4 route`) so CI runs green on Ubuntu Linux.
3. **Safety Over Blind Automation**:
   - The compiler rejects dangling `dialer-proxy` chains, empty groups, or leaked metadata nodes before writing output.
   - `diagnose` bypasses ambient proxy environment variables via `urllib.request.ProxyHandler({})` and performs zero write operations so AI coding agents can safely invoke it anytime.
   - The failover controller refuses to mutate non-`Selector` groups (`URLTest`, `Fallback`, `GLOBAL`, `PROXY`) and never replays non-idempotent writes after connection teardown.
4. **Zero-Dependency Runtime Footprint**: Runs on standard Python 3.11+ (`ruamel.yaml`, `PyYAML`, `requests`), serves a pure-HTML/SVG mobile-friendly dashboard without CDNs, and ships a 100%-offline `egress-pilot demo` mode.

---

## 4. Architecture Decision Records

- [ADR-001: Zero-SPOF Multi-Hop Egress Compilation & Anti-Loop Guards](adr-001-chain-without-spof.md)
- [ADR-002: Protocol-Stage Attribution, Hysteresis & ACK-Gated Alerting](adr-002-probe-noise-reduction.md)
- [ADR-003: Idempotency-Safe CLI Failover & Multi-Agent Concurrency Guard](adr-003-safe-cli-failover.md)
- [ADR-004: TUN x Tailscale Coexistence & Three-Layer Defense](adr-004-tun-tailscale-coexistence.md)
- [ADR-005: Multi-Host Profile Synchronization & Atomic iCloud Delivery](adr-005-atomic-icloud-delivery.md)
- [Private-to-Public Sanitized Sync-Back Checklist](sync-back-checklist.md)
