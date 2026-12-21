# ADR-005: Multi-Host Profile Synchronization & Atomic iCloud Delivery

## Context

Developers who run the same egress configuration across multiple workstations (e.g., a primary desktop Mac and a laptop Mac, plus Linux CI or servers) commonly share compiled proxy profiles via iCloud Drive or synced folders. Naive file writes in this setup trigger three recurring operational bugs:

1. **Treating the Client's Runtime Copy (`Core/config.yaml`) as Source of Truth**:
   - Proxy clients rewrite or cache their runtime `Core/config.yaml` during UI edits, auto-updates, or iCloud merges.
   - Editing or backing up `Core/config.yaml` directly loses structural intent (comments, upstream merge topology, `maintenance_overrides`, `Selector` guards) and causes silent drift across machines.
2. **iCloud Drive Conflict Copies on Non-Atomic Writes**:
   - Standard `open(path, "w")` or even plain `os.replace()` into `~/Library/Mobile Documents/...` can race with `bird` / `cloudd` synchronization daemons, producing duplicate `"profile 2.yaml"` conflict files or partially synced YAML that crashes the proxy core on reload.
3. **Hard Failures Across Heterogeneous Machines**:
   - A `compiler.yaml` checked into a synced workspace often lists multiple `copy_to` destinations (e.g., a local client folder plus an iCloud Drive container). On a Linux host or a secondary Mac that does not have every client installed, failing hard on a missing `copy_to` directory breaks automation unnecessarily.
   - Triggering GUI reloads unconditionally during automated batch runs or headless CI can steal focus or fail when the desktop client is closed.

## Decision

Separate **declarative source**, **compiled artifact**, and **host-aware atomic delivery** in `src/egress_pilot/compiler/delivery.py`:

1. **Single Source of Truth (`compiler.yaml` + Raw Upstream Subscriptions)**:
   - Compiled profiles (and client runtime `Core/config.yaml`) are strictly disposable build artifacts.
   - All topology, multi-upstream `base_groups`, `region_auto_groups`, `github_group`, `dns_override`, and `maintenance_overrides` live in `compiler.yaml` and are re-emitted deterministically via `egress-pilot compile`.
2. **macOS iCloud Coordinated Atomic Replacement (`NSFileCoordinator`)**:
   - When `sys.platform == "darwin"` and a `copy_to` destination resides under `Library/Mobile Documents`, `copy_output_file()` delegates the write to `/usr/bin/swift` invoking `NSFileCoordinator.coordinate(writingItemAt:options:.forReplacing)` combined with `Data.write(to:options:.atomic)`.
   - On non-iCloud local paths and non-macOS platforms (Linux/CI), `atomic_copy_file()` writes a sibling `.tmp` file and atomically swaps it via `os.replace()`.
   - When writing into Stash's iCloud container (`iCloud~ws~stash~icloud`) on macOS, `detect_stash_config_folder()` optionally discovers the local `stash-mac-config-folder` preference (`defaults read ws.stash.app.mac`) and mirrors the compiled file atomically to keep local and iCloud views in sync without duplicating writes.
3. **Cross-Machine Tolerant `copy_to` & Explicit Reload Boundaries**:
   - Missing `copy_to` directories emit a clear stderr warning (`[copy_to] warning: skipping missing directory`) and record a `skipped missing dir` delivery action instead of aborting compilation; existing non-directory paths still raise `DeliveryError`.
   - Local client reload hooks (macOS menu bar AppleScript reload for a running Stash process, or user-configured `output.reload_command`) are best-effort (failures log warnings without failing the build) and can be disabled cleanly with `egress-pilot compile --no-reload`.
   - Non-macOS environments never invoke `/usr/bin/swift`, `/usr/bin/defaults`, `/usr/bin/pgrep`, or `/usr/bin/osascript`, guaranteeing 100% clean execution on Ubuntu Linux CI.

## Consequences

- Multi-Mac iCloud Drive profile delivery avoids `cloudd` conflict copies and half-written YAML files.
- The exact same `compiler.yaml` can be compiled on a primary Mac, a secondary Mac, or a headless Linux CI runner without per-host config forks.
- Operators retain deterministic control over reload side effects (`--no-reload` for dry-ish staging or unattended scripts).
