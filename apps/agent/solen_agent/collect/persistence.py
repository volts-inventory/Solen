"""Persistence-mechanism enumeration.

Counts the user-writable files an attacker would plant to keep code
running across reboots:

    macOS    — user LaunchAgents + LaunchDaemons (and login items via
               `~/Library/LaunchAgents`)
    Windows  — Run / RunOnce registry keys + `Startup` folders
    Linux    — user systemd units, user crontab, `~/.config/autostart/`

This is a coarse signal — the count alone doesn't say "evil". A clean
laptop will have 5-10 legitimate persistence entries; a freshly
compromised one will have *more* than the long-running baseline. Drift
detection on this count picks up new persistence within minutes of an
attacker planting it.

Read-only — no privileged calls. Failures degrade silently to 0 so a
locked-down host doesn't prevent the rest of the feature pipeline from
running.
"""

from __future__ import annotations

import os
import platform
from typing import Iterable

# macOS persistence locations. System-wide ones require read perms on
# /Library/{LaunchAgents,LaunchDaemons} which are world-readable by
# default; user-scope ones live under $HOME so the agent's own user
# can always inspect them.
MACOS_DIRS: tuple[str, ...] = (
    '~/Library/LaunchAgents',
    '~/Library/LaunchDaemons',
    '/Library/LaunchAgents',
    '/Library/LaunchDaemons',
)

# Linux per-user persistence dirs. /etc/cron.* and /etc/systemd/system/
# are intentionally excluded — those need root to mutate so they're a
# different threat model and would be added in a separate "system
# persistence" feature.
LINUX_DIRS: tuple[str, ...] = (
    '~/.config/autostart',
    '~/.config/systemd/user',
)

# Linux user crontab path. `crontab -l` would be more accurate but
# requires fork+exec; the file lives under /var/spool/cron and is only
# readable as root. We approximate by checking ~/.crontab if present
# (some setups use it) and fall back to 0 otherwise.
LINUX_CRONTAB_FILES: tuple[str, ...] = (
    '~/.crontab',
)


def _expanduser_safe(p: str) -> str:
    """Resolve a leading `~` against `$HOME`. We only call into
    `os.path.expanduser` when the path actually starts with `~` so that
    absolute paths flow through unchanged — calls to `expanduser` are
    sometimes patched by tests on this codebase, and we don't want to
    accidentally rewrite paths that have nothing to expand.
    """
    if not p.startswith('~'):
        return p
    try:
        return os.path.expanduser(p)
    except Exception:
        return p


def _count_files_in(dirs: Iterable[str]) -> int:
    total = 0
    for d in dirs:
        path = _expanduser_safe(d)
        if not os.path.isdir(path):
            continue
        try:
            for name in os.listdir(path):
                if name.startswith('.'):
                    # skip dot-files / `.DS_Store` etc — not persistence units
                    continue
                full = os.path.join(path, name)
                if os.path.isfile(full):
                    total += 1
        except OSError:
            continue
    return total


def _count_macos_persistence() -> int:
    return _count_files_in(MACOS_DIRS)


def _count_linux_persistence() -> int:
    n = _count_files_in(LINUX_DIRS)
    for f in LINUX_CRONTAB_FILES:
        path = _expanduser_safe(f)
        if os.path.isfile(path):
            n += 1
    return n


def _count_windows_persistence() -> int:
    """Count Run/RunOnce registry values + Startup folder shortcuts.

    Falls back to 0 when winreg isn't importable (i.e. we're being
    unit-tested on Linux). The agent treats a 0 here as "no signal" —
    drift detection will still pick up changes once the agent runs on
    a real Windows host.
    """
    n = 0
    try:
        import winreg  # type: ignore[import-not-found]
    except ImportError:
        return 0

    keys = (
        (winreg.HKEY_CURRENT_USER, r'Software\Microsoft\Windows\CurrentVersion\Run'),
        (winreg.HKEY_CURRENT_USER, r'Software\Microsoft\Windows\CurrentVersion\RunOnce'),
        (winreg.HKEY_LOCAL_MACHINE, r'Software\Microsoft\Windows\CurrentVersion\Run'),
        (winreg.HKEY_LOCAL_MACHINE, r'Software\Microsoft\Windows\CurrentVersion\RunOnce'),
    )
    for hive, sub in keys:
        try:
            with winreg.OpenKey(hive, sub) as k:
                _, count, _ = winreg.QueryInfoKey(k)
                n += int(count)
        except OSError:
            continue

    # Startup folders.
    startup = os.environ.get('APPDATA')
    if startup:
        n += _count_files_in([os.path.join(startup, r'Microsoft\Windows\Start Menu\Programs\Startup')])
    program_data = os.environ.get('PROGRAMDATA')
    if program_data:
        n += _count_files_in([os.path.join(program_data, r'Microsoft\Windows\Start Menu\Programs\StartUp')])
    return n


def count_persistence_entries() -> int:
    """Cross-platform total of "ways code could survive a reboot".

    Implementations are best-effort — exceptions are swallowed and
    counted as 0 for that source so the agent never crashes on a
    permissions-restricted host.
    """
    sysname = platform.system().lower()
    try:
        if sysname == 'darwin':
            return _count_macos_persistence()
        if sysname == 'windows':
            return _count_windows_persistence()
        return _count_linux_persistence()
    except Exception:
        return 0
