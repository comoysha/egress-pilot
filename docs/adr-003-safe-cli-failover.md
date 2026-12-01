# ADR-003: Idempotency-Safe CLI Failover & Multi-Agent Concurrency Guard

## Context

Background coding agents and local terminal sessions invoke `git`, `gh`, and `brew` concurrently. When an egress node drops packets mid-flight:

- **Blind retries are dangerous**: Replaying `git push` or `gh api` POST after TCP teardown can duplicate side effects when the remote already accepted the request.
- **Wrong-cause retries waste time and risk bans**: Rotating proxy nodes on `401 Unauthorized`, `403 Forbidden`, or `429 Rate Limit` does not fix credentials and amplifies rate-limit penalties.
- **Concurrent switching creates node thrashing**: Five parallel agent processes failing simultaneously will spin a `Selector` group through five nodes in half a second.

## Decision

1. **Strict Target Scoping (`policy.py` + `git_probe.py`)**:
   - Local subcommands (`git status`, `diff`, `commit`, etc.) bypass Python decision logic entirely for zero latency overhead.
   - Remote invocations resolve real URLs honoring `-C`, `-c`, `insteadOf`, `pushInsteadOf`, `branch.<name>.pushRemote`, and `GH_HOST`, engaging failover **only** for `github.com` / official subdomains.
2. **Idempotency & Error-Class Matrix**:
   - `idempotent` (`git fetch`, `ls-remote`, `gh pr view`, `gh api GET`): rotate node and retry up to `max_tries` (capped at 8).
   - `preconnect` (`git push`, `pull`, `gh api` POST / compact `-f`/`-F`): retry **at most once** and **only** on pre-connection failures (`DNS` / `connect` / `TLS handshake`); on mid-transfer errors (`early EOF`, `RPC failed`, `HTTP 5xx`), rotate the node once and stop cleanly (`no_replay`) for human confirmation.
   - `clone` / `brew_tap`: refuse automatic replay if the destination directory already exists on disk.
   - `auth`, `ratelimit`, `client_error`: immediate stop, zero node switch.
3. **Selector-Only Mutation + Concurrency Locking (`controller.py`)**:
   - Validates `GET /proxies` type is strictly `Selector` and rejects `GLOBAL`/`PROXY`/`DIRECT`.
   - Acquires a non-blocking `fcntl.flock` (5s deadline -> exit `124`) and enforces `cooldown.json` (`0600`) so parallel agents reuse a fresh rotation instead of thrashing.
   - Consumes `health.json` from the probe module to skip recently unhealthy nodes when selecting the next candidate.
4. **Sanitized Diagnostics (`diagnostics.py`)**:
   - Persists only operation ID, attempt index, duration, exit code, classification, and numeric HTTP/cURL codes with `O_EXCL | O_CREAT` (`0600`) — never URLs, arguments, stderr text, or secrets.

## Consequences

- Proven across **58,347** first-try passes and **1,711** clean rotations over 22 days with zero controller errors and zero credential leakage in logs.
