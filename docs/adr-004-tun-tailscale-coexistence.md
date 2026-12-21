# ADR-004: TUN x Tailscale Coexistence & Three-Layer Defense

## Context

When running a TUN-mode proxy client (Stash / Mihomo / Clash enhanced mode) alongside Tailscale on the same host (macOS or Linux), two subtle failure modes repeatedly break mesh connectivity and upstream subscription management:

1. **TUN Skip-List Hijacking `100.64.0.0/10` (One-Way Tailscale Blackhole)**:
   - Many proxy clients ship a default TUN "skip-proxy" / "bypass-route" CIDR list that includes `100.64.0.0/10` (RFC 6598 CGNAT — the exact range used by Tailscale).
   - To "bypass TUN", the proxy client installs an OS-level IPv4 route directing `100.64.0.0/10` to the physical LAN gateway (e.g., `192.168.x.1` via `en0` / `eth0`).
   - Because that route overrides Tailscale's own `utun` / `tailscale0` interface route, outbound packets to peers (`100.x.y.z`) leave over the LAN router instead of the WireGuard tunnel and are silently dropped. Inbound packets may still arrive over DERP/WireGuard, producing a confusing one-way disconnect where the host appears online in the admin console yet cannot initiate SSH or HTTP to any tailnet peer.
   - Simultaneously, if `controlplane.tailscale.com` is not excluded from `fake-ip-filter` and `DIRECT` rules, Tailscale's control-plane handshake can be captured by `198.18.0.0/15` fake-ip and fail to recover after network transitions.

2. **TUN & Fake-IP Pollution of Subscription Refreshes and Latency Probes**:
   - When TUN + `fake-ip` mode is active, standard system DNS resolution returns synthetic `198.18.x.x` addresses and outbound TCP sockets are silently intercepted by `utun`.
   - Fetching an upstream subscription YAML through the broken proxy chain creates a circular dependency (cannot refresh nodes when the active proxy is down), while measuring TCP RTT through TUN measures the proxy core's local accept latency instead of the physical network path to the node.

## Decision

Establish a **three-layer defense** spanning diagnostics, declarative compilation, and TUN-bypass subscription synchronization:

### Layer 1: Read-Only OS Route & Config Doctor (`egress-pilot diagnose --doctor`)

- Inspect the host IPv4 routing table strictly read-only (`netstat -rn -f inet` on macOS, `ip -4 route show` on Linux) in `src/egress_pilot/diagnose/doctor.py`.
- Detect any route within `100.64.0.0/10` pointing to a physical interface (`en*`, `eth*`, `wlan*`, etc.) or an IP LAN gateway (`192.168.x.1`) instead of a tunnel interface (`utun*`, `tailscale*`, `wg*`), while recognizing macOS self-referential `UH` host routes on `utun*` as healthy.
- Cross-check the optional `--config` YAML to verify `controlplane.tailscale.com` is present in both `dns.fake-ip-filter` and a `DIRECT` rule.
- Emit deterministic text or `--json` output (`schema_version: "1.0"`, `read_only: true`) so both humans and AI coding agents can triage conflicts without mutating proxy state.

### Layer 2: Declarative Regression Guard in the Compiler (`maintenance_overrides`)

- Never rely on manual GUI edits to keep Tailscale rules intact across subscription refreshes.
- Encode `controlplane.tailscale.com` and UDP STUN bypasses directly in `compiler.yaml` under `maintenance_overrides` (applied *after* upstream `dns_override` cleanup in `src/egress_pilot/compiler/engine.py`):
  - `dns.fake-ip-filter-append`: appends `controlplane.tailscale.com` (and optional STUN domains) so control-plane resolution returns real IPs.
  - `prepend_rules`: prepends `DOMAIN,controlplane.tailscale.com,DIRECT` and `AND,((DOMAIN-KEYWORD,stun),(NETWORK,UDP)),DIRECT` ahead of catch-all proxy rules.
- Every `egress-pilot compile` run deterministically re-applies these guards, preventing upstream subscription updates from re-introducing fake-ip capture.

### Layer 3: Physical-NIC TUN-Bypass Subscription Engine (`egress-pilot sync`)

- Detect the active physical egress NIC (`detect_physical_interface` in `src/egress_pilot/sync/network.py`), explicitly excluding virtual/tunnel interfaces (`utun*`, `awdl*`, `tailscale*`, `docker*`, `wg*`, etc.), `198.18.0.0/15` (fake-ip), and `100.64.0.0/10` (Tailscale CGNAT).
- Resolve subscription and node hostnames through **pure-IP HTTPS DoH** (`https://1.1.1.1/dns-query`, `https://223.5.5.5/resolve`, `https://1.12.12.12/resolve`) bound to the physical interface so local fake-ip DNS cannot intercept lookups.
- Fetch subscription YAML using `curl --noproxy '*' --interface <nic> --resolve <host>:<port>:<ip>`, completely bypassing both system proxy env vars and TUN default routes.
- Measure real node reachability via OS-level socket interface binding:
  - macOS: `IP_BOUND_IF` (`setsockopt(IPPROTO_IP, 25, ifindex)`).
  - Linux: `SO_BINDTODEVICE` (`setsockopt(SOL_SOCKET, SO_BINDTODEVICE, iface)`).
  - Unprivileged containers / unsupported OSes: gracefully degrade to `unbound_fallback` with an explicit `bind_warning` rather than crashing.

## Consequences

- Operators and AI agents can confirm in one command (`egress-pilot diagnose --doctor --json`) whether a Tailscale disconnect is caused by a proxy TUN skip-list route override.
- Recompiling upstream subscriptions never regresses Tailscale control-plane or STUN bypass rules.
- Subscription refreshes and node liveness checks remain operational even when the active proxy pool is completely down, without turning off TUN mode.
