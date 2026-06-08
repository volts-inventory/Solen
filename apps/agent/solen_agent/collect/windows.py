import os

from .base import SUSPICIOUS_NAMES, BaseCollector

__all__ = ['WindowsCollector', 'SUSPICIOUS_NAMES']


class WindowsCollector(BaseCollector):
    _common_listen_ports = frozenset({80, 443, 135, 139, 445, 3389})
    _system_bin_dirs = (
        'c:/windows/system32', 'c:/windows/syswow64', 'c:/windows',
        'c:/program files', 'c:/program files (x86)',
    )

    def _temp_dirs(self) -> list[str]:
        dirs: list[str] = []
        for env in ('TEMP', 'TMP'):
            val = os.environ.get(env)
            if val:
                dirs.append(val)
        local = os.environ.get('LOCALAPPDATA')
        if local:
            dirs.append(os.path.join(local, 'Temp'))
        userprofile = os.environ.get('USERPROFILE')
        if userprofile:
            dirs.append(os.path.join(userprofile, 'Downloads'))
        dirs.append('C:/Windows/Temp')
        return dirs

    def _unusual_exec_dirs(self) -> list[str]:
        return self._temp_dirs()

    def _hidden_scan_dirs(self) -> list[str]:
        return self._temp_dirs()
