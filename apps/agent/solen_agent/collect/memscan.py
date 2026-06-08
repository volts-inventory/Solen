"""Memory-anomaly scanner — Linux `/proc/<pid>/maps` inspection.

Real EDR watches for code that lives in memory in shapes a normal program
never uses: writable+executable pages (the staging ground for shellcode),
executable anonymous mappings with no file backing (reflectively-loaded
modules), executable mappings whose backing file was deleted on disk (a
common evasion), and executable mappings backed by a file under a
world-writable / temp directory.

These map to MITRE ATT&CK:

  * **T1055 Process Injection** — rwx pages, anonymous executable mappings.
  * **T1620 Reflective Code Loading** — executable region with no on-disk
    backing, or a deleted backing file.

`scan_memory_anomalies(pids=None, *, cap=200)` reads `/proc/<pid>/maps` for a
bounded set of pids and returns one row per anomaly. It is fully defensive:

  * On a non-Linux host (no `/proc`) it returns ``[]`` immediately.
  * A missing / unreadable / vanished `/proc/<pid>/maps` is skipped.
  * Each file is read line-bounded, and the number of pids is capped.

No privileged calls beyond reading `/proc`, which already gates on the
agent's own uid — pids it can't read are simply skipped.
"""

from __future__ import annotations

import os
from typing import Any

# MITRE tags used in the returned rows.
_T_PROCESS_INJECTION = 'T1055'
_T_REFLECTIVE_LOADING = 'T1620'

# Directories whose files are attacker-controllable on a typical host. An
# executable mapping backed by a file here is suspicious.
_WORLD_WRITABLE_BACKING_DIRS: tuple[str, ...] = (
    '/tmp/', '/var/tmp/', '/dev/shm/', '/run/shm/',
)

# Bound how many lines we *classify* from a single maps file. A normal process
# has a few hundred mappings; a JIT-heavy one can have thousands. This keeps a
# pathological process from blowing the per-tick budget.
_MAX_LINES_PER_FILE = 4000

# Hard ceiling on how many raw lines we'll even read+pre-filter from one maps
# file. Pre-filtering (cheap perms-token scan) is far cheaper than classifying,
# so we can afford to skim more lines than we classify — this is what lets an
# anomalous w/x mapping buried past `_MAX_LINES_PER_FILE` benign entries still
# be found. Still bounded so a pathological maps file can't run away.
_MAX_LINES_SKIM = 200000

# Ceiling on how many EXECUTABLE lines we'll actually run through the (regex-ish)
# classifier per maps file. Executable lines are prioritised over non-exec ones,
# but they are NOT unbounded: a process crafted with tens of thousands of tiny
# PROT_EXEC mappings would otherwise force ~_MAX_LINES_SKIM classifications per
# tick (a CPU-DoS amplification). A few thousand exec mappings is already far
# beyond any legitimate (even JIT-heavy) process, so this captures every real
# anomaly while bounding the per-tick work.
_MAX_EXEC_LINES_CLASSIFIED = 4000


def _proc_root() -> str:
    """Return the procfs root. Indirected so tests can point it elsewhere."""
    return '/proc'


def maps_path(pid: int) -> str:
    """Resolve the maps path for a pid. Overridable seam for tests."""
    return os.path.join(_proc_root(), str(pid), 'maps')


def _proc_name(pid: int) -> str:
    """Best-effort process name from `/proc/<pid>/comm`. Never raises."""
    try:
        with open(os.path.join(_proc_root(), str(pid), 'comm')) as f:
            return f.read().strip()
    except Exception:
        return ''


def _iter_pids(cap: int) -> list[int]:
    """Enumerate numeric pid dirs under procfs, bounded by `cap`."""
    root = _proc_root()
    out: list[int] = []
    try:
        names = os.listdir(root)
    except Exception:
        return out
    for name in names:
        if not name.isdigit():
            continue
        try:
            out.append(int(name))
        except ValueError:
            continue
        if len(out) >= cap:
            break
    return out


def _classify_line(line: str) -> tuple[str, str, str] | None:
    """Classify a single `/proc/<pid>/maps` line.

    A maps line looks like::

        7f3c...-7f3c... rwxp 00000000 00:00 0    /path/to/lib.so (deleted)

    Returns ``(anomaly, region, path)`` when the mapping is anomalous, else
    ``None``. Fully defensive against malformed lines.
    """
    parts = line.split(None, 5)
    if len(parts) < 5:
        return None
    region = parts[0]
    perms = parts[1]
    # perms is like 'rwxp' / 'r-xp' / 'rw-p'. Guard length.
    if len(perms) < 3:
        return None
    readable = perms[0] == 'r'
    writable = perms[1] == 'w'
    executable = perms[2] == 'x'

    path = parts[5].strip() if len(parts) >= 6 else ''

    # rwx: writable AND executable simultaneously — the canonical injection /
    # shellcode-staging signal (T1055), regardless of backing.
    if writable and executable:
        return ('rwx', region, path)

    if not executable:
        return None

    # From here: an executable (r-x / --x) mapping. The interesting evasions
    # are about *where* it's backed.
    if not path:
        # Executable anonymous mapping with no file backing — reflective load
        # / injected code cave (T1620). (readable kept for clarity.)
        _ = readable
        return ('exec_anon', region, '')

    # Pseudo-paths the kernel emits for special mappings are not anomalies.
    if path.startswith('[') and path.endswith(']'):
        return None

    if path.endswith('(deleted)'):
        # Executable mapping whose backing file was unlinked — classic
        # "drop, map, delete" evasion (T1620).
        return ('exec_deleted', region, path)

    # Resolve realpath so a symlinked dir or `..` in the backing path can't
    # dodge the world-writable prefix check (we keep the original path in the
    # row for evidence). realpath never raises here (pure string resolution
    # when the target is absent), but stay defensive.
    try:
        resolved = os.path.realpath(path)
    except Exception:
        resolved = path
    low = resolved.lower()
    if any(low.startswith(d) for d in _WORLD_WRITABLE_BACKING_DIRS):
        return ('exec_world_writable', region, path)

    return None


# Map each anomaly kind to its MITRE technique + a human label.
_ANOMALY_MITRE = {
    'rwx': _T_PROCESS_INJECTION,
    'exec_anon': _T_REFLECTIVE_LOADING,
    'exec_deleted': _T_REFLECTIVE_LOADING,
    'exec_world_writable': _T_REFLECTIVE_LOADING,
}


def _line_is_executable(line: str) -> bool:
    """Cheap pre-filter: is this maps line's mapping EXECUTABLE ('x' bit set)?

    Every memory anomaly we actually emit (rwx, exec_anon, exec_deleted,
    exec_world_writable) requires the execute bit. The previous pre-filter keyed
    on any 'w', so benign ``rw-`` data mappings (every heap/anon page) were
    treated as "candidates" and could pad out `_MAX_LINES_PER_FILE`, crowding a
    genuine ``rwx`` / exec-anon line past the budget. Keying strictly on 'x'
    keeps the candidate set to the handful of execute-bearing lines so the real
    anomaly is always classified.

    The perms token is the second whitespace field (e.g. ``rwxp`` / ``r-xp``).
    """
    parts = line.split(None, 2)
    if len(parts) < 2:
        return False
    perms = parts[1]
    # 'x' is at index 2 in a well-formed perms token (rwxp); be tolerant of
    # short/odd tokens by scanning, but the execute bit is what matters.
    return 'x' in perms


def _scan_one(pid: int, name_cache: dict[int, str]) -> list[dict[str, Any]]:
    """Scan a single pid's maps file. Never raises; skips on any error.

    EXECUTABLE lines (the only ones that can be an anomaly) are collected via a
    precise 'x'-bit pre-filter and PRIORITISED — a small set of exec mappings
    can't be crowded out by a flood of benign writable-only (``rw-``) data
    mappings the attacker pads in (file order is attacker-influenceable). Exec
    lines are still bounded, by `_MAX_EXEC_LINES_CLASSIFIED`, so a process with
    tens of thousands of tiny PROT_EXEC mappings can't force ~`_MAX_LINES_SKIM`
    classifications per tick (a CPU-DoS amplification). Non-executable lines are
    only retained up to the remaining budget (they can't yield an anomaly
    anyway, but bounding the work keeps the tick cheap). Reading/skimming stays
    bounded by `_MAX_LINES_SKIM`.
    """
    path = maps_path(pid)
    rows: list[dict[str, Any]] = []
    try:
        with open(path, encoding='utf-8', errors='replace') as f:
            executable: list[str] = []
            rest: list[str] = []
            for i, line in enumerate(f):
                if i >= _MAX_LINES_SKIM:
                    break
                if _line_is_executable(line):
                    if len(executable) < _MAX_EXEC_LINES_CLASSIFIED:
                        executable.append(line)
                    # Beyond the exec cap we stop collecting; far more exec
                    # mappings than this means a crafted PROT_EXEC flood, and
                    # any real anomaly is already in the first few thousand.
                elif len(rest) < _MAX_LINES_PER_FILE:
                    # Only retain as many non-exec lines as could fit the
                    # budget; beyond that they'd never be classified anyway.
                    rest.append(line)
    except (FileNotFoundError, ProcessLookupError, PermissionError, OSError):
        return []
    except Exception:
        return []

    # Classify the (capped) executable lines first — they're the only
    # anomaly-bearing lines — then fill the remaining budget with the rest.
    budgeted_rest = rest[:max(0, _MAX_LINES_PER_FILE - len(executable))]
    for line in executable + budgeted_rest:
        try:
            result = _classify_line(line)
        except Exception:
            continue
        if result is None:
            continue
        anomaly, region, mpath = result
        if pid not in name_cache:
            name_cache[pid] = _proc_name(pid)
        rows.append(
            {
                'pid': pid,
                'name': name_cache[pid],
                'anomaly': anomaly,
                'region': region,
                'path': mpath,
                'mitre': _ANOMALY_MITRE.get(anomaly, _T_PROCESS_INJECTION),
            }
        )
    return rows


def scan_memory_anomalies(
    pids: list[int] | None = None, *, cap: int = 200
) -> list[dict[str, Any]]:
    """Scan `/proc/<pid>/maps` for memory anomalies (T1055 / T1620).

    `pids` restricts the scan; when ``None`` we enumerate procfs (bounded by
    `cap`). On a host without `/proc` (non-Linux) returns ``[]``.

    Each returned row is::

        {'pid', 'name', 'anomaly', 'region', 'path', 'mitre'}

    where `anomaly` is one of ``rwx`` | ``exec_anon`` | ``exec_deleted`` |
    ``exec_world_writable``.
    """
    # Non-Linux / no procfs: nothing to scan.
    if not os.path.isdir(_proc_root()):
        return []

    if pids is None:
        scan_pids = _iter_pids(cap)
    else:
        scan_pids = list(pids)[:cap]

    name_cache: dict[int, str] = {}
    out: list[dict[str, Any]] = []
    for pid in scan_pids:
        try:
            out.extend(_scan_one(int(pid), name_cache))
        except Exception:
            continue
    return out


__all__ = ['scan_memory_anomalies', 'maps_path']
