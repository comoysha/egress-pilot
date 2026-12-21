# ADR-001: Zero-SPOF Multi-Hop Egress Compilation & Anti-Loop Guards

## Context

When consuming strict external AI APIs or developer endpoints across borders:

1. **Shared transit nodes** provide high throughput and regional redundancy, but their shared datacenter exit IPs frequently trigger risk-control throttling or account blocks.
2. **Direct fixed static exits** solve IP reputation, yet often suffer severe cross-ocean packet loss when dialed directly from residential ISPs.
3. **Self-hosted single-VPS relays** temporarily bridge latency, but introduce a fragile **Single Point of Failure (SPOF)**: any ISP route flap or server maintenance takes down the entire egress path.

## Decision

Instead of building bespoke relay servers as a single bottleneck, compile upstream multi-region transit subscriptions declaratively into **per-node `dialer-proxy` chains** pointing to a fixed static exit:

- **Transit Pool as Hop 1 + Fixed Static Exit as Hop 2**: Every candidate transit node in the upstream `AI` group becomes a chained `socks5` node with `dialer-proxy: <transit-node>`. If one transit region degrades, the `fallback` / `select` group rotates hop 1 without changing the external static exit IP seen by target APIs.
- **Keep a Separate Manual `Selector` for GitHub (`github_group`)**: Users and external CLI resilience tools (such as [`netretry`](https://github.com/comoysha/netretry)) require deterministic node selection. Stripping `url`/`interval`/`tolerance` fields turns the GitHub group into a pure manual `Selector` so automated rotations never fight `url-test` timers.
- **Prepend `IP-CIDR` `DIRECT` Rules for Numeric Relay IPs**: If a relay node IP falls through to a catch-all `MATCH` rule, traffic loops back through the tunnel, shrinking effective MTU and silently stalling SSH/TLS handshakes (`inject_direct_ip_rules`).
- **Isolate Upstream DoH `nameserver-policy` Flakiness**: Upstream subscriptions sometimes ship custom `nameserver-policy` DoH endpoints that intermittently return `SERVFAIL`. Different proxy cores tolerate this differently; stripping untrusted upstream `nameserver-policy` and substituting deterministic public resolvers (`apply_dns_override`) plus post-cleanup `maintenance_overrides` keeps resolution consistent across cores.

## Consequences

- Zero single-VPS dependency for daily reliability; adding or refreshing upstream subscriptions requires one deterministic `egress-pilot compile` pass.
- All structural invariants (dangling `dialer-proxy`, missing group members, fake billing/metadata nodes) fail validation before writing output.
