"""Managed Git hooks and per-host OS auto-sync (Linux user crontab / macOS LaunchAgent)."""

from __future__ import annotations

import os
import plistlib
import shutil
import subprocess
import sys
import time
from pathlib import Path
from typing import Any

from .common import atomic_write_text

HOOK_MARKER = "# MANAGED BY AGENTCTL AUTO-SYNC"
HOOK_NAMES: tuple[str, ...] = ("post-commit", "post-merge", "post-rewrite", "post-checkout")
CRON_TAG = "# agent-kit-auto-sync"
LAUNCHD_LABEL = "io.github.ihainan.agentkit.sync"


def render_git_hook_script() -> str:
    return (
        "#!/bin/sh\n"
        f"{HOOK_MARKER}\n"
        'KIT_DIR="$(CDPATH= cd -- "$(dirname -- "$0")/../.." && pwd)"\n'
        'if [ -x "$KIT_DIR/bin/agentctl" ]; then\n'
        '  "$KIT_DIR/bin/agentctl" sync --auto || true\n'
        "fi\n"
    )


def install_git_hooks(kit_root: Path) -> dict[str, list[str]]:
    """Install idempotent auto-sync Git hooks in kit_root/.git/hooks without overwriting custom user hooks."""
    hooks_dir = kit_root / ".git" / "hooks"
    installed: list[str] = []
    preserved_custom: list[str] = []
    if not hooks_dir.is_dir():
        return {"installed": installed, "preserved_custom": preserved_custom}

    script = render_git_hook_script()
    for name in HOOK_NAMES:
        hp = hooks_dir / name
        if hp.exists() or hp.is_symlink():
            if hp.is_symlink():
                preserved_custom.append(name)
                continue
            existing = hp.read_text(encoding="utf-8", errors="replace")
            if HOOK_MARKER not in existing:
                preserved_custom.append(name)
                continue
            if existing == script and (hp.stat().st_mode & 0o111):
                continue
        atomic_write_text(hp, script, default_mode=0o755, preserve_mode=False, forbid_symlink=True)
        os.chmod(hp, 0o755)
        installed.append(name)
    return {"installed": installed, "preserved_custom": preserved_custom}


def remove_git_hooks(kit_root: Path) -> list[str]:
    hooks_dir = kit_root / ".git" / "hooks"
    removed: list[str] = []
    if not hooks_dir.is_dir():
        return removed
    for name in HOOK_NAMES:
        hp = hooks_dir / name
        if hp.is_file() and not hp.is_symlink():
            txt = hp.read_text(encoding="utf-8", errors="replace")
            if HOOK_MARKER in txt:
                hp.unlink()
                removed.append(name)
    return removed


def git_hooks_status(kit_root: Path) -> dict[str, str]:
    hooks_dir = kit_root / ".git" / "hooks"
    out: dict[str, str] = {}
    for name in HOOK_NAMES:
        hp = hooks_dir / name
        if not hp.exists() and not hp.is_symlink():
            out[name] = "missing"
        elif hp.is_file() and not hp.is_symlink() and HOOK_MARKER in hp.read_text(encoding="utf-8", errors="replace"):
            out[name] = "installed"
        else:
            out[name] = "custom"
    return out


def _read_crontab() -> str:
    res = subprocess.run(["crontab", "-l"], capture_output=True, text=True)
    if res.returncode == 0:
        return res.stdout
    stderr_l = (res.stderr or "").lower()
    if "no crontab" in stderr_l:
        return ""
    raise RuntimeError(f"Failed to read crontab (rc={res.returncode}): {res.stderr.strip()}")


def _write_crontab(new_text: str, backup_dir: Path, prev_text: str) -> None:
    backup_dir.mkdir(parents=True, mode=0o700, exist_ok=True)
    ts = time.strftime("%Y%m%d-%H%M%S")
    bak = backup_dir / f"crontab-{ts}.bak"
    atomic_write_text(bak, prev_text, default_mode=0o600, preserve_mode=False, forbid_symlink=True)
    res = subprocess.run(["crontab", "-"], input=new_text, capture_output=True, text=True)
    if res.returncode != 0:
        raise RuntimeError(f"Failed to update crontab (rc={res.returncode}): {res.stderr.strip()}")


def _select_stable_python3() -> str:
    """Prefer a stable non-virtualenv Python >= 3.11 binary for crontab and launchd entries."""
    candidates = ("/usr/bin/python3", "/opt/homebrew/bin/python3", "/usr/local/bin/python3")
    for cand in candidates:
        if os.path.isfile(cand) and os.access(cand, os.X_OK):
            res = subprocess.run(
                [cand, "-I", "-c", "import sys; raise SystemExit(0 if sys.version_info >= (3, 11) else 1)"],
                capture_output=True,
            )
            if res.returncode == 0:
                return cand
    found = shutil.which("python3")
    if found and "/.venv/" not in found and "/venv/" not in found:
        return found
    return sys.executable


def build_cron_line(kit_root: Path, home: Path, interval_minutes: int = 5) -> str:
    iv = max(1, min(int(interval_minutes), 59))
    py_bin = _select_stable_python3()
    agentctl_bin = (kit_root / "bin" / "agentctl").resolve()
    log_path = home / ".config" / "agent-kit" / "auto-sync.log"
    sched = "* * * * *" if iv == 1 else f"*/{iv} * * * *"
    return f'{sched} "{py_bin}" -I "{agentctl_bin}" sync --auto >> "{log_path}" 2>&1  {CRON_TAG}'


def build_launchd_plist(kit_root: Path, home: Path, local_dir: Path, interval_minutes: int = 5) -> bytes:
    iv_sec = max(60, int(interval_minutes) * 60)
    py_bin = _select_stable_python3()
    agentctl_bin = str((kit_root / "bin" / "agentctl").resolve())
    log_path = str(home / ".config" / "agent-kit" / "auto-sync.log")
    watch_paths = [
        str(kit_root / "rules"),
        str(kit_root / "mcp"),
        str(kit_root / "skills"),
        str(local_dir / "rules"),
    ]
    payload: dict[str, Any] = {
        "Label": LAUNCHD_LABEL,
        "ProgramArguments": [py_bin, "-I", agentctl_bin, "sync", "--auto"],
        "WatchPaths": watch_paths,
        "StartInterval": iv_sec,
        "ThrottleInterval": 3,
        "RunAtLoad": False,
        "StandardOutPath": log_path,
        "StandardErrorPath": log_path,
    }
    return plistlib.dumps(payload)


def enable_auto_sync(
    kit_root: Path,
    *,
    home: Path,
    local_dir: Path,
    interval_minutes: int = 5,
    platform_override: str | None = None,
    skip_scheduler_exec: bool = False,
) -> dict[str, Any]:
    plat = platform_override or sys.platform
    state_dir = home / ".config" / "agent-kit"
    backup_dir = state_dir / "backups"
    state_dir.mkdir(parents=True, mode=0o700, exist_ok=True)
    (local_dir / "rules").mkdir(parents=True, mode=0o700, exist_ok=True)

    hook_rep = install_git_hooks(kit_root)
    result: dict[str, Any] = {
        "platform": plat,
        "git_hooks": git_hooks_status(kit_root),
        "hooks_updated": hook_rep["installed"],
        "scheduler": "none",
    }

    if plat == "darwin":
        plist_dir = home / "Library" / "LaunchAgents"
        plist_dir.mkdir(parents=True, exist_ok=True)
        plist_path = plist_dir / f"{LAUNCHD_LABEL}.plist"
        plist_bytes = build_launchd_plist(kit_root, home, local_dir, interval_minutes)
        atomic_write_text(plist_path, plist_bytes.decode("utf-8"), default_mode=0o644, preserve_mode=False, forbid_symlink=True)
        if not skip_scheduler_exec and shutil.which("launchctl"):
            uid = os.getuid()
            subprocess.run(["launchctl", "bootout", f"gui/{uid}/{LAUNCHD_LABEL}"], capture_output=True)
            b_res = subprocess.run(["launchctl", "bootstrap", f"gui/{uid}", str(plist_path)], capture_output=True, text=True)
            if b_res.returncode != 0:
                subprocess.run(["launchctl", "load", "-w", str(plist_path)], capture_output=True, text=True)
        result["scheduler"] = "launchd"
        result["plist"] = str(plist_path)
    else:
        cron_line = build_cron_line(kit_root, home, interval_minutes)
        result["scheduler"] = "crontab"
        result["cron_line"] = cron_line
        if not skip_scheduler_exec:
            prev = _read_crontab()
            kept = [ln for ln in prev.splitlines() if CRON_TAG not in ln]
            kept.append(cron_line)
            new_txt = "\n".join(kept).rstrip("\n") + "\n"
            _write_crontab(new_txt, backup_dir, prev)
            verify_lines = [ln for ln in _read_crontab().splitlines() if CRON_TAG in ln]
            if len(verify_lines) != 1:
                raise RuntimeError(f"Crontab verification failed: expected 1 '{CRON_TAG}' line, found {len(verify_lines)}")
    return result


def disable_auto_sync(
    kit_root: Path,
    *,
    home: Path,
    remove_hooks: bool = False,
    platform_override: str | None = None,
    skip_scheduler_exec: bool = False,
) -> dict[str, Any]:
    plat = platform_override or sys.platform
    backup_dir = home / ".config" / "agent-kit" / "backups"
    removed_hooks = remove_git_hooks(kit_root) if remove_hooks else []
    sched_changed = False

    if plat == "darwin":
        plist_path = home / "Library" / "LaunchAgents" / f"{LAUNCHD_LABEL}.plist"
        if not skip_scheduler_exec and shutil.which("launchctl") and plist_path.exists():
            uid = os.getuid()
            subprocess.run(["launchctl", "bootout", f"gui/{uid}/{LAUNCHD_LABEL}"], capture_output=True)
        if plist_path.exists():
            plist_path.unlink()
            sched_changed = True
    else:
        if not skip_scheduler_exec and shutil.which("crontab"):
            prev = _read_crontab()
            kept = [ln for ln in prev.splitlines() if CRON_TAG not in ln]
            if len(kept) != len(prev.splitlines()):
                new_txt = ("\n".join(kept).rstrip("\n") + "\n") if kept else ""
                _write_crontab(new_txt, backup_dir, prev)
                sched_changed = True

    return {
        "platform": plat,
        "scheduler_disabled": sched_changed,
        "removed_hooks": removed_hooks,
        "git_hooks": git_hooks_status(kit_root),
    }


def auto_sync_status(
    kit_root: Path,
    *,
    home: Path,
    platform_override: str | None = None,
    skip_scheduler_exec: bool = False,
) -> dict[str, Any]:
    plat = platform_override or sys.platform
    hooks = git_hooks_status(kit_root)
    drift_file = home / ".config" / "agent-kit" / "drift-alert.txt"
    drift_msg = drift_file.read_text(encoding="utf-8").strip() if drift_file.is_file() else ""

    sched_type = "launchd" if plat == "darwin" else "crontab"
    sched_enabled = False
    sched_detail = ""
    if plat == "darwin":
        plist_path = home / "Library" / "LaunchAgents" / f"{LAUNCHD_LABEL}.plist"
        sched_enabled = plist_path.is_file()
        sched_detail = str(plist_path) if sched_enabled else "LaunchAgent plist not installed"
    else:
        if not skip_scheduler_exec and shutil.which("crontab"):
            try:
                lines = [ln for ln in _read_crontab().splitlines() if CRON_TAG in ln and not ln.lstrip().startswith("#")]
                sched_enabled = len(lines) > 0
                sched_detail = lines[0] if lines else "No agent-kit-auto-sync entry in user crontab"
            except Exception as exc:
                sched_detail = str(exc)
        else:
            sched_detail = "crontab check skipped"

    return {
        "platform": plat,
        "git_hooks": hooks,
        "all_hooks_installed": all(v == "installed" for v in hooks.values()),
        "scheduler": sched_type,
        "scheduler_enabled": sched_enabled,
        "scheduler_detail": sched_detail,
        "drift_alert": drift_msg or None,
    }
