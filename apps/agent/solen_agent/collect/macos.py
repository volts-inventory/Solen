import os
import subprocess

import psutil

from .base import _MAX_PROCS, _MAX_SIGN_CHECKS, SUSPICIOUS_NAMES, BaseCollector

__all__ = ['MacOSCollector', 'SUSPICIOUS_NAMES']


class MacOSCollector(BaseCollector):
    _common_listen_ports = frozenset({22, 53, 80, 443, 631, 5353, 5900})
    _system_bin_dirs = (
        '/usr/sbin', '/usr/bin', '/usr/libexec', '/sbin', '/bin',
        '/system', '/library/apple', '/usr/local/bin', '/usr/local/sbin',
    )

    def _home(self) -> str:
        return os.path.expanduser('~')

    def _unusual_exec_dirs(self) -> list[str]:
        home = self._home()
        return [
            '/tmp', '/var/tmp', '/dev/shm',
            os.path.join(home, '.cache'),
            os.path.join(home, 'Downloads'),
        ]

    def _hidden_scan_dirs(self) -> list[str]:
        home = self._home()
        return [
            '/tmp', '/var/tmp', '/dev/shm',
            home,
            os.path.join(home, '.config', 'autostart'),
            os.path.join(home, '.cache'),
            os.path.join(home, 'Downloads'),
        ]

    def _codesign_verify(self, exe: str) -> bool:
        """Return True if ``exe`` verifies as signed, False otherwise.

        Factored out so tests can monkeypatch it. Never raises: a missing
        ``codesign`` binary or a timeout is treated as "could not determine"
        and reported as signed (i.e. not counted) so we never block the tick.
        """
        try:
            res = subprocess.run(
                ['codesign', '--verify', '--no-strict', exe],
                capture_output=True,
                timeout=1.5,
            )
            return res.returncode == 0
        except Exception:
            return True

    def count_unsigned_binaries(self) -> int:
        """Count distinct running-process binaries that fail ``codesign``.

        Dedupes exe paths and caps the number of verifications per tick. A
        missing/timed-out ``codesign`` leaves a binary un-counted rather than
        raising.
        """
        seen: set[str] = set()
        count = 0
        scanned = 0
        try:
            for p in psutil.process_iter(['exe']):
                if scanned >= _MAX_PROCS or len(seen) >= _MAX_SIGN_CHECKS:
                    break
                scanned += 1
                try:
                    exe = p.info.get('exe')
                except Exception:
                    continue
                if not exe or exe in seen:
                    continue
                seen.add(exe)
                if not self._codesign_verify(exe):
                    count += 1
        except Exception:
            return count
        return count
