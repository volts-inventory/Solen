"""Process-tree analyzer: cross-platform parent-child structural features.

Reads the live process table once via `psutil.process_iter` and computes
features that depend on the parent-child graph rather than per-process
attributes. Today this exposes one score:

    suspicious_parent_child_pairs
        Count of "shell-like" processes whose parent is a "spawner-like"
        process (Office macro, mail client, browser, etc.). This is a classic
        living-off-the-land / macro-execution signal — a Word document
        spawning powershell.exe is almost never benign.

The collector is OS-agnostic; per-OS collectors call into it. Privilege
requirements: none beyond what `psutil.process_iter()` already needs.
"""

from __future__ import annotations

from typing import Iterable

import psutil

# Lower-cased basenames of process executables that *behave like shells* —
# i.e., have an interactive interpreter / scripting surface that an attacker
# would chain off another process. Tracked separately per-OS basename so
# Windows .exe and POSIX bare names both match.
SHELL_LIKE_NAMES: frozenset[str] = frozenset(
    {
        'bash',
        'sh',
        'zsh',
        'fish',
        'dash',
        'ksh',
        'powershell',
        'powershell.exe',
        'pwsh',
        'pwsh.exe',
        'cmd',
        'cmd.exe',
        'wscript',
        'wscript.exe',
        'cscript',
        'cscript.exe',
        'mshta',
        'mshta.exe',
        # High-confidence Windows LOLBins (fetch-and-exec / proxy-exec).
        'certutil',
        'certutil.exe',
        'bitsadmin',
        'bitsadmin.exe',
        'regsvr32.exe',
        'rundll32.exe',
        'python',
        'python3',
        'python.exe',
        'python3.exe',
        'ruby',
        'perl',
    }
)

# Lower-cased basenames of common "spawner-like" parents — a shell descended
# from one of these is almost always suspicious. The list is intentionally
# narrow to keep false-positive rate low; expand only with evidence.
SUSPICIOUS_PARENT_NAMES: frozenset[str] = frozenset(
    {
        # Microsoft Office
        'winword.exe',
        'excel.exe',
        'powerpnt.exe',
        'msaccess.exe',
        'outlook.exe',
        'onenote.exe',
        'visio.exe',
        # Mail / chat clients
        'thunderbird',
        'thunderbird.exe',
        # Browsers
        'chrome',
        'chrome.exe',
        'firefox',
        'firefox.exe',
        'msedge.exe',
        'safari',
        # PDF readers
        'acrord32.exe',
        'acrobat.exe',
        # macOS Office variants
        'microsoft word',
        'microsoft excel',
        'microsoft powerpoint',
        'microsoft outlook',
    }
)


def _norm_name(raw: str | None) -> str:
    """Lower-case, strip path, normalize whitespace. None → ''."""
    if not raw:
        return ''
    base = raw.rsplit('/', 1)[-1].rsplit('\\', 1)[-1]
    return base.strip().lower()


def count_suspicious_parent_child_pairs(
    procs: Iterable[psutil.Process] | None = None,
) -> int:
    """Count `(suspicious_parent → shell_like_child)` edges in the process tree.

    Pass `procs` to use a pre-fetched iterator (saves a second
    `process_iter` call when the caller already has one); otherwise this
    enumerates the live table.
    """
    if procs is None:
        procs = psutil.process_iter(['name'])

    # Build pid → name map first so we don't have to call .parent() repeatedly
    # (which itself does a fresh syscall on most OSes).
    pid_to_name: dict[int, str] = {}
    pid_to_ppid: dict[int, int] = {}
    for p in procs:
        try:
            info = p.info
            name = _norm_name(info.get('name'))
            pid_to_name[p.pid] = name
            # ppid() is cheap on Linux/macOS (parses /proc or sysctl); on
            # Windows it goes through OpenProcess which is rate-limited at
            # very high process counts. Both are well within the agent's
            # per-tick budget.
            pid_to_ppid[p.pid] = p.ppid()
        except (psutil.NoSuchProcess, psutil.AccessDenied):
            continue

    pairs = 0
    for pid, name in pid_to_name.items():
        if name not in SHELL_LIKE_NAMES:
            continue
        ppid = pid_to_ppid.get(pid)
        if ppid is None:
            continue
        parent_name = pid_to_name.get(ppid, '')
        if parent_name in SUSPICIOUS_PARENT_NAMES:
            pairs += 1
    return pairs
