# EgressPilot Architecture

## 1. Three-Layer Closed Loop

EgressPilot decomposes egress reliability into three decoupled layers that share lightweight, atomic JSON/TSV contracts:

```mermaid
flowchart TB
  subgraph Compile["1. Declarative Compile Layer"]
    Base["Base Subscription YAML"] --> Engine["compiler.engine"]
    Spec["compiler.yaml (Chain + Selector + DNS + Rules)"] --> Engine
    Engine -->|"AST-validated output"| Profile["Compiled Mihomo/Clash Profile"]
  end

  subgraph Core["Local Proxy Runtime"]
    Profile --> ProxyCore["Mihomo / Clash / Stash Core"]
    ProxyCore -->|"Static-Chain group"| FixedExit["Fixed Egress (dialer-proxy)"]
    ProxyCore -->|"Manual Selector group"| Pool["Multi-Region Transit Pool"]
  end

  subgraph Observe["2. Observability & Probe Layer"]
    Targets["targets.yaml"] --> Probe["probe.runner / checks"]
    Probe -->|"SOCKS5 / HTTP / TCP"| FixedExit
    Probe -->|"http_proxy"| ProxyCore
    Probe -->|"rounds.jsonl + state.json"| Dash["probe.dashboard (:8793)"]
    Probe -->|"ACK-gated webhook"| Alerts["Feishu / Slack / Discord / Generic"]
    Probe -->|"atomic health.json"| Bridge["unhealthy_nodes"]
  end

  subgraph Heal["3. Idempotency-Safe CLI Failover Layer"]
    CLI["git / gh / brew invocation"] --> Wrap["failover.runner"]
    Wrap --> Policy["failover.policy + git_probe + brew_tap"]
    Policy -->|"retryable network error"| Ctrl["failover.controller"]
    Bridge -.->|"deprioritize unhealthy"| Ctrl
    Ctrl -->|"flock + cooldown + Selector guard"| ProxyCore
    Wrap -->|"0600 diagnostics + activity.tsv"| Dash
  end
```

## 2. Design Principles

1. **Zero Secret Leakage by Structure**: Compiler configs, runtime `.env`, `state/`, and `logs/` stay strictly local; example templates use RFC 5737 TEST-NET IP ranges (`198.51.100.0/24`, `203.0.113.0/24`) and `.invalid` domains.
2. **Safety Over Blind Automation**:
   - The compiler refuses dangling `dialer-proxy` chains or leaked metadata nodes before touching disk.
   - The failover controller refuses to mutate non-`Selector` groups (`URLTest`, `Fallback`, `GLOBAL`, `PROXY`).
   - Non-idempotent CLI writes (`git push`, `gh api` POST/PATCH/DELETE, partially populated `git clone`) never automatically replay after transport teardown.
3. **Zero-Dependency Runtime Footprint**: Runs on standard Python 3.11+ (`ruamel.yaml`, `PyYAML`, `requests`), serves a pure-HTML/SVG dashboard without CDNs, and ships a 100%-offline `demo` mode.
