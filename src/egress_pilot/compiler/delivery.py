"""Cross-platform atomic profile delivery with optional macOS iCloud NSFileCoordinator support."""
from __future__ import annotations

import os
import shutil
import subprocess
import sys
from pathlib import Path
from typing import Any, Callable

STASH_ICLOUD_CONTAINER = "iCloud~ws~stash~icloud"
STASH_APP_DOMAIN = "ws.stash.app.mac"
STASH_CONFIG_FOLDER_KEY = "stash-mac-config-folder"

_SWIFT_COORDINATED_COPY_SCRIPT = r"""
import Foundation

let args = CommandLine.arguments
guard args.count == 3 else {
    fputs("expected 2 arguments: src dest\n", stderr)
    exit(2)
}

let srcURL = URL(fileURLWithPath: args[1])
let dstURL = URL(fileURLWithPath: args[2])

do {
    let data = try Data(contentsOf: srcURL)
    let coordinator = NSFileCoordinator(filePresenter: nil)
    var coordError: NSError?
    var writeError: Error?
    var didRun = false
    coordinator.coordinate(writingItemAt: dstURL, options: .forReplacing, error: &coordError) { newURL in
        didRun = true
        do {
            try data.write(to: newURL, options: .atomic)
        } catch {
            writeError = error
        }
    }
    if let err = writeError ?? coordError {
        throw err
    }
    if !didRun {
        fputs("NSFileCoordinator accessor did not run\n", stderr)
        exit(1)
    }
} catch {
    fputs("\(error.localizedDescription)\n", stderr)
    exit(1)
}
"""

_MACOS_STASH_RELOAD_APPLESCRIPT = """
tell application "System Events"
    tell process "Stash"
        set statusItem to menu bar item 1 of menu bar 2
        click statusItem
        delay 0.2
        repeat 4 times
            if exists menu 1 of statusItem then exit repeat
            delay 0.1
        end repeat
        try
            tell menu 1 of statusItem
                if exists menu item "Reload Config" then
                    click menu item "Reload Config"
                else if exists menu item "重新加载配置" then
                    click menu item "重新加载配置"
                else
                    error "Reload Config menu item not found"
                end if
            end tell
        on error errMsg number errNum
            try
                key code 53
            end try
            error errMsg number errNum
        end try
    end tell
end tell
"""


class DeliveryError(Exception):
    """Raised when atomic output delivery fails on a reachable destination."""


def _effective_platform(platform: str | None = None) -> str:
    return platform if platform is not None else sys.platform


def is_icloud_mobile_docs_path(dest: Path, *, platform: str | None = None) -> bool:
    """Return True on macOS when dest resides under Library/Mobile Documents."""
    if _effective_platform(platform) != "darwin":
        return False
    parts = Path(os.path.expanduser(os.fspath(dest))).parts
    return any(
        parts[i] == "Library" and parts[i + 1] == "Mobile Documents"
        for i in range(len(parts) - 1)
    )


def is_stash_icloud_path(dest: Path, *, platform: str | None = None) -> bool:
    """Return True on macOS when dest is inside Stash's iCloud Drive container."""
    if not is_icloud_mobile_docs_path(dest, platform=platform):
        return False
    return STASH_ICLOUD_CONTAINER in Path(os.path.expanduser(os.fspath(dest))).parts


def atomic_copy_file(src: Path, dest: Path) -> None:
    """Atomically copy src to dest via sibling temporary file + os.replace."""
    dest.parent.mkdir(parents=True, exist_ok=True)
    tmp = dest.with_suffix(dest.suffix + ".tmp")
    shutil.copyfile(src, tmp)
    os.replace(tmp, dest)


def copy_file_coordinated(
    src: Path,
    dest: Path,
    *,
    runner: Callable[..., subprocess.CompletedProcess[str]] = subprocess.run,
) -> None:
    """Copy src to dest via macOS NSFileCoordinator (.forReplacing + atomic write)."""
    src_path = os.path.abspath(os.path.expanduser(os.fspath(src)))
    dest_path = os.path.abspath(os.path.expanduser(os.fspath(dest)))
    try:
        proc = runner(
            ["/usr/bin/swift", "-", src_path, dest_path],
            input=_SWIFT_COORDINATED_COPY_SCRIPT,
            capture_output=True,
            text=True,
            timeout=30,
        )
    except (OSError, subprocess.SubprocessError) as exc:
        raise DeliveryError(f"NSFileCoordinator copy failed for {dest}: {exc}") from exc
    if proc.returncode != 0:
        detail = (proc.stderr or proc.stdout or f"exit code {proc.returncode}").strip()
        raise DeliveryError(f"NSFileCoordinator copy failed for {dest}: {detail}")


def copy_output_file(
    src: Path,
    dest: Path,
    *,
    platform: str | None = None,
    runner: Callable[..., subprocess.CompletedProcess[str]] = subprocess.run,
) -> str:
    """Copy generated file to dest, using NSFileCoordinator on macOS iCloud Drive."""
    if is_icloud_mobile_docs_path(dest, platform=platform):
        copy_file_coordinated(src, dest, runner=runner)
        return "NSFileCoordinator"
    atomic_copy_file(src, dest)
    return "atomic_copy"


def detect_stash_config_folder(
    *,
    platform: str | None = None,
    runner: Callable[..., subprocess.CompletedProcess[str]] = subprocess.run,
) -> Path | None:
    """Return local Stash macOS configured profile folder if set and exists."""
    if _effective_platform(platform) != "darwin":
        return None
    try:
        res = runner(
            ["/usr/bin/defaults", "read", STASH_APP_DOMAIN, STASH_CONFIG_FOLDER_KEY],
            capture_output=True,
            text=True,
            timeout=5,
        )
    except (OSError, subprocess.SubprocessError):
        return None
    if res.returncode != 0:
        return None
    raw = (res.stdout or "").strip()
    if not raw:
        return None
    folder = Path(os.path.expanduser(raw))
    if not folder.is_dir():
        return None
    return folder


def reload_local_stash(
    *,
    platform: str | None = None,
    runner: Callable[..., subprocess.CompletedProcess[str]] = subprocess.run,
) -> bool:
    """Trigger local Stash macOS menu bar 'Reload Config' without failing compilation."""
    if _effective_platform(platform) != "darwin":
        return False

    try:
        pgrep = runner(
            ["/usr/bin/pgrep", "-x", "Stash"],
            capture_output=True,
            text=True,
            timeout=5,
        )
    except (OSError, subprocess.SubprocessError) as exc:
        print(f"[reload] warning: failed to check Stash process ({exc}), skipping reload", file=sys.stderr)
        return False

    if pgrep.returncode != 0 or not (pgrep.stdout or "").strip():
        return False

    try:
        res = runner(
            ["/usr/bin/osascript", "-"],
            input=_MACOS_STASH_RELOAD_APPLESCRIPT,
            capture_output=True,
            text=True,
            timeout=10,
        )
    except (OSError, subprocess.SubprocessError) as exc:
        print(f"[reload] warning: Stash reload failed ({exc})", file=sys.stderr)
        return False

    if res.returncode != 0:
        detail = (res.stderr or res.stdout or f"exit code {res.returncode}").strip()
        print(f"[reload] warning: Stash reload failed ({detail})", file=sys.stderr)
        return False
    return True


def deliver_output(
    out_path: Path,
    out_cfg: dict[str, Any],
    *,
    no_reload: bool = False,
    platform: str | None = None,
    runner: Callable[..., subprocess.CompletedProcess[str]] = subprocess.run,
) -> list[str]:
    """Deliver compiled output to configured copy_to targets with cross-platform tolerance."""
    eff_platform = _effective_platform(platform)
    actions: list[str] = []
    copied_dirs: set[Path] = set()
    out_parent_resolved = out_path.parent.resolve()

    wrote_stash_icloud = False
    wrote_stash_local = False

    sync_folder_enabled = bool(out_cfg.get("sync_macos_config_folder", True))
    local_stash_folder: Path | None = None
    if eff_platform == "darwin" and sync_folder_enabled:
        local_stash_folder = detect_stash_config_folder(platform=eff_platform, runner=runner)
    local_stash_resolved = local_stash_folder.resolve() if local_stash_folder is not None else None

    def _copy_to_dir(dest_dir: Path, *, auto_sync: bool = False) -> None:
        nonlocal wrote_stash_icloud, wrote_stash_local
        resolved = dest_dir.resolve()
        if resolved in copied_dirs or resolved == out_parent_resolved:
            return
        dest = dest_dir / out_path.name
        mode = copy_output_file(out_path, dest, platform=eff_platform, runner=runner)
        copied_dirs.add(resolved)
        tag = "auto_config_folder" if auto_sync else mode
        actions.append(f"copied ({tag}) -> {dest}")
        if is_stash_icloud_path(dest, platform=eff_platform):
            wrote_stash_icloud = True
        if local_stash_resolved is not None and resolved == local_stash_resolved:
            wrote_stash_local = True

    copy_to = out_cfg.get("copy_to")
    if copy_to:
        targets = [copy_to] if isinstance(copy_to, str) else list(copy_to)
        for item in targets:
            if not isinstance(item, str) or not item.strip():
                continue
            dest_dir = Path(os.path.expanduser(item.strip()))
            if not dest_dir.exists():
                print(
                    f"[copy_to] warning: skipping missing directory: {dest_dir}",
                    file=sys.stderr,
                )
                actions.append(f"skipped missing dir: {dest_dir}")
                continue
            if not dest_dir.is_dir():
                raise DeliveryError(f"copy_to target is not a directory: {dest_dir}")
            _copy_to_dir(dest_dir)

    if wrote_stash_icloud and local_stash_folder is not None:
        _copy_to_dir(local_stash_folder, auto_sync=True)

    reload_hook = out_cfg.get("reload_command")
    should_reload_stash = wrote_stash_icloud or wrote_stash_local
    if no_reload:
        if should_reload_stash or reload_hook:
            actions.append("reload skipped (--no-reload)")
    else:
        if should_reload_stash and reload_local_stash(platform=eff_platform, runner=runner):
            actions.append("reloaded Stash")
        if reload_hook:
            cmd = reload_hook if isinstance(reload_hook, list) else [str(reload_hook)]
            try:
                proc = runner(cmd, capture_output=True, text=True, timeout=15)
                if proc.returncode == 0:
                    actions.append(f"reload hook ok: {cmd[0]}")
                else:
                    detail = (proc.stderr or proc.stdout or f"exit {proc.returncode}").strip()
                    print(f"[reload] warning: reload hook failed ({detail})", file=sys.stderr)
                    actions.append(f"reload hook failed: {cmd[0]}")
            except (OSError, subprocess.SubprocessError) as exc:
                print(f"[reload] warning: reload hook error ({exc})", file=sys.stderr)
                actions.append(f"reload hook error: {cmd[0]}")

    return actions
