"""Shared collector base class for all platforms.

The three per-OS collectors (Linux/macOS/Windows) were ~90% duplicated. This
module hoists every shared method onto :class:`BaseCollector`; subclasses
override only the genuinely platform-specific configuration:

    * ``_common_listen_ports`` — the listen-port allowlist set.
    * ``_hidden_scan_dirs()`` — directories scanned for hidden files.
    * ``_system_bin_dirs`` — canonical system-binary directories used for
      masquerade / unsigned-proxy detection.
    * ``_codesign_verify()`` — signing strategy (macOS shells out to
      ``codesign``; Linux/Windows use a writable-path proxy).

Every method here is defensive: psutil/OS calls are wrapped in try/except,
return a number, never raise, and are bounded so a single tick can't blow
the per-tick budget.
"""

from __future__ import annotations

import os
import re
import time
from typing import Any

import psutil

from .network import count_external_listen_ports, count_outbound_connections
from .persistence import count_persistence_entries
from .process_tree import count_suspicious_parent_child_pairs

# Low-value corroborating signal: process names/cmdlines that frequently show
# up in offensive tooling. Kept as a cheap substring match; path-based signals
# (below) are far stronger but this stays as a backstop.
SUSPICIOUS_NAMES = [
    'mimikatz', 'procdump', 'nc', 'ncat', 'netcat', 'powershell', 'psexec',
    'meterpreter', 'cobalt', 'beacon', 'quasar', 'revsh', 'linpeas', 'winpeas',
]

# Bound how many processes we touch per behavioural scan so a host with tens
# of thousands of processes can't blow the per-tick budget.
_MAX_PROCS = 4000
# Bound entries scanned per hidden-file directory.
_MAX_DIR_ENTRIES = 2000
# Cap distinct binaries verified per unsigned-binary scan.
_MAX_SIGN_CHECKS = 40

# Known system-binary basenames an attacker likes to impersonate. A binary
# with one of these names running from outside the canonical system dirs is a
# classic masquerade.
_MASQUERADE_NAMES = frozenset(
    {
        # POSIX
        'sshd', 'systemd', 'init', 'cron', 'crond', 'bash', 'sh', 'launchd',
        'syslogd', 'dbus-daemon', 'getty', 'agetty', 'kthreadd', 'udevd',
        # Windows
        'svchost.exe', 'services.exe', 'lsass.exe', 'winlogon.exe',
        'csrss.exe', 'smss.exe', 'explorer.exe', 'spoolsv.exe', 'taskhostw.exe',
    }
)

# Encoded / fetch-and-exec cmdline indicators. Matched against the joined,
# lower-cased cmdline.
_ENCODED_PATTERNS = [
    re.compile(r'-enc(?:odedcommand)?\b'),
    re.compile(r'frombase64string'),
    re.compile(r'\biex\b'),
    re.compile(r'invoke-expression'),
    re.compile(r'(?:curl|wget)\b[^|]*\|\s*(?:sh|bash)\b'),
    re.compile(r'\|\s*(?:sh|bash)\b'),
    re.compile(r'certutil\b[^\n]*(?:-urlcache|-decode|-encode)'),
    re.compile(r'bitsadmin\b[^\n]*/transfer'),
    re.compile(r'base64\b[^|]*-d[^|]*\|\s*(?:sh|bash)\b'),
    re.compile(r'python[0-9.]*\s+-c\b[^\n]*(?:exec\(|eval\()'),
]
# Long base64-looking token (fetch-and-exec payloads / -enc blobs).
_B64_TOKEN = re.compile(r'[A-Za-z0-9+/]{120,}={0,2}')


def _basename(path: str | None) -> str:
    if not path:
        return ''
    return path.rsplit('/', 1)[-1].rsplit('\\', 1)[-1].lower()


def _norm_path(path: str | None) -> str:
    """Lower-case + forward-slash a path for prefix comparison."""
    if not path:
        return ''
    return path.replace('\\', '/').lower()


class BaseCollector:
    # ---- platform-specific configuration (overridden by subclasses) --------
    _common_listen_ports: frozenset[int] = frozenset()
    # Canonical system-binary directories (lower-cased, forward-slash).
    _system_bin_dirs: tuple[str, ...] = ()

    def _hidden_scan_dirs(self) -> list[str]:
        """Directories scanned for suspicious hidden files."""
        return []

    def _unusual_exec_dirs(self) -> list[str]:
        """World-writable / temp / staging dirs that are suspicious to exec from."""
        return []

    # ---- shared process enumeration ----------------------------------------
    def list_processes(self) -> list[dict[str, Any]]:
        out = []
        for p in psutil.process_iter(['pid', 'ppid', 'name', 'exe', 'username', 'cmdline']):
            try:
                info = p.info
            except Exception:
                continue
            out.append(info)
        return out

    def count_suspicious_process_names(self) -> int:
        count = 0
        for p in psutil.process_iter(['name', 'cmdline']):
            try:
                n = (p.info.get('name') or '').lower()
                cmd = ' '.join(p.info.get('cmdline') or []).lower()
            except Exception:
                continue
            for s in SUSPICIOUS_NAMES:
                if s in n or s in cmd:
                    count += 1
                    break
        return count

    # ---- behavioural signals (§1) ------------------------------------------
    def count_exec_from_unusual_path(self) -> int:
        """Processes whose executable lives in a world-writable / temp / staging dir.

        Path is a far stronger signal than process name: a legitimate binary
        rarely executes from /tmp, /dev/shm, or a user's Downloads folder.
        """
        try:
            unusual = tuple(_norm_path(d) for d in self._unusual_exec_dirs() if d)
        except Exception:
            unusual = ()
        count = 0
        scanned = 0
        try:
            for p in psutil.process_iter(['exe']):
                if scanned >= _MAX_PROCS:
                    break
                scanned += 1
                try:
                    exe = p.info.get('exe')
                except Exception:
                    continue
                if not exe:
                    continue
                npath = _norm_path(exe)
                if any(npath.startswith(d.rstrip('/') + '/') for d in unusual if d):
                    count += 1
                    continue
                if self._is_world_writable(exe):
                    count += 1
        except Exception:
            return count
        return count

    def count_masquerade_procs(self) -> int:
        """Processes named like a system binary but running from a non-system dir."""
        sys_dirs = self._system_bin_dirs
        count = 0
        scanned = 0
        try:
            for p in psutil.process_iter(['name', 'exe']):
                if scanned >= _MAX_PROCS:
                    break
                scanned += 1
                try:
                    name = _basename(p.info.get('name'))
                    exe = p.info.get('exe')
                except Exception:
                    continue
                if name not in _MASQUERADE_NAMES:
                    continue
                if not exe:
                    # Kernel threads / inaccessible exe — not a masquerade signal.
                    continue
                npath = _norm_path(exe)
                if not any(npath.startswith(d.rstrip('/') + '/') for d in sys_dirs):
                    count += 1
        except Exception:
            return count
        return count

    def count_encoded_cmdlines(self) -> int:
        """Processes whose cmdline shows encoded / fetch-and-exec execution."""
        count = 0
        scanned = 0
        try:
            for p in psutil.process_iter(['cmdline']):
                if scanned >= _MAX_PROCS:
                    break
                scanned += 1
                try:
                    parts = p.info.get('cmdline') or []
                    cmd = ' '.join(parts).lower()
                except Exception:
                    continue
                if not cmd:
                    continue
                if any(pat.search(cmd) for pat in _ENCODED_PATTERNS):
                    count += 1
                    continue
                if _B64_TOKEN.search(cmd):
                    count += 1
        except Exception:
            return count
        return count

    # ---- unsigned binaries (§2) --------------------------------------------
    def _is_world_writable(self, path: str) -> bool:
        try:
            mode = os.stat(path).st_mode
            return bool(mode & 0o002)
        except Exception:
            return False

    def _is_root_owned(self, path: str) -> bool:
        try:
            return os.stat(path).st_uid == 0
        except Exception:
            # Can't stat (Windows / permissions) — don't treat as suspicious.
            return True

    def count_unsigned_binaries(self) -> int:
        """Count running-process executables that look untracked/unsigned.

        Default (Linux/Windows) proxy — there is no universal binary signing
        on Linux, so we approximate: a distinct process executable counts when
        it resides on a writable/temp/home path, OR (where we can stat it) is
        not owned by root while living outside the canonical system bin dirs.
        macOS overrides this with a real ``codesign`` check.
        """
        try:
            unusual = tuple(
                _norm_path(d).rstrip('/') for d in self._unusual_exec_dirs() if d
            )
        except Exception:
            unusual = ()
        sys_dirs = self._system_bin_dirs
        seen: set[str] = set()
        count = 0
        scanned = 0
        try:
            for p in psutil.process_iter(['exe']):
                if scanned >= _MAX_PROCS:
                    break
                scanned += 1
                try:
                    exe = p.info.get('exe')
                except Exception:
                    continue
                if not exe or exe in seen:
                    continue
                seen.add(exe)
                npath = _norm_path(exe)
                in_unusual = any(npath.startswith(d + '/') for d in unusual if d)
                in_system = any(
                    npath.startswith(d.rstrip('/') + '/') for d in sys_dirs
                )
                if in_unusual or self._is_world_writable(exe):
                    count += 1
                elif not in_system and not self._is_root_owned(exe):
                    count += 1
        except Exception:
            return count
        return count

    # ---- hidden files (§2) -------------------------------------------------
    def count_hidden_files(self) -> int:
        """Count suspicious hidden entries across a per-OS dir set.

        A hidden (dotfile) entry counts as suspicious when it was modified in
        the last 60 minutes OR carries the executable bit / an executable
        extension. Entries scanned per directory are capped.
        """
        now = time.time()
        recent_window = 60 * 60
        exec_exts = ('.sh', '.exe', '.bat', '.cmd', '.ps1', '.py', '.elf', '.bin')
        count = 0
        try:
            dirs = self._hidden_scan_dirs()
        except Exception:
            return 0
        for base in dirs:
            if not base or not os.path.isdir(base):
                continue
            scanned = 0
            try:
                names = os.listdir(base)
            except Exception:
                continue
            for name in names:
                if scanned >= _MAX_DIR_ENTRIES:
                    break
                scanned += 1
                if not name.startswith('.') or name in ('.', '..'):
                    continue
                full = os.path.join(base, name)
                suspicious = False
                try:
                    st = os.stat(full)
                    if (now - st.st_mtime) <= recent_window:
                        suspicious = True
                    elif st.st_mode & 0o111:
                        suspicious = True
                except Exception:
                    pass
                if not suspicious and name.lower().endswith(exec_exts):
                    suspicious = True
                if suspicious:
                    count += 1
        return count

    # ---- network / kernel / persistence (delegating, shared) ---------------
    def count_unusual_listen_ports(self) -> int:
        common = self._common_listen_ports
        ports = set()
        try:
            for c in psutil.net_connections(kind='inet'):
                if c.status == psutil.CONN_LISTEN and c.laddr and c.laddr.port:
                    ports.add(c.laddr.port)
        except Exception:
            return 0
        return sum(1 for p in ports if p not in common)

    def kernel_anomaly_score(self) -> float:
        return 0.0

    def count_suspicious_parent_child_pairs(self) -> int:
        return count_suspicious_parent_child_pairs()

    def count_persistence_entries(self) -> int:
        return count_persistence_entries()

    def count_external_listen_ports(self) -> int:
        return count_external_listen_ports()

    def count_outbound_connections(self) -> int:
        return count_outbound_connections()

    def uptime_hours(self) -> float:
        try:
            return max(0.0, (time.time() - psutil.boot_time()) / 3600.0)
        except Exception:
            return 0.0


__all__ = ['BaseCollector', 'SUSPICIOUS_NAMES']
