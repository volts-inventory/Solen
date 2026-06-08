import os

from .base import SUSPICIOUS_NAMES, BaseCollector

__all__ = ['LinuxCollector', 'SUSPICIOUS_NAMES']


class LinuxCollector(BaseCollector):
    _common_listen_ports = frozenset({22, 53, 80, 443, 631, 5353})
    _system_bin_dirs = (
        '/usr/sbin', '/usr/bin', '/sbin', '/bin', '/usr/lib', '/usr/libexec',
        '/usr/local/sbin', '/usr/local/bin', '/lib', '/lib64',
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
