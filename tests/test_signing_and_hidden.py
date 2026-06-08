"""Tests for count_unsigned_binaries and count_hidden_files."""

from __future__ import annotations

import os
import tempfile
import time
import unittest

from apps.agent.solen_agent.collect import base as base_mod
from apps.agent.solen_agent.collect.linux import LinuxCollector
from apps.agent.solen_agent.collect.macos import MacOSCollector


class FakeProc:
    def __init__(self, exe=None):
        self._exe = exe
        self.info = {'exe': exe}


def make_process_iter(procs):
    def _iter(attrs=None):
        for p in procs:
            p.info = {'exe': p._exe}
            yield p

    return _iter


class UnsignedBinariesLinuxTest(unittest.TestCase):
    def setUp(self):
        self.collector = LinuxCollector()
        self._orig = base_mod.psutil.process_iter

    def tearDown(self):
        base_mod.psutil.process_iter = self._orig

    def test_writable_path_proxy_benign(self):
        base_mod.psutil.process_iter = make_process_iter([
            FakeProc(exe='/usr/bin/bash'),
            FakeProc(exe='/usr/sbin/sshd'),
        ])
        # Root-owned system binaries should not count.
        self.collector._is_root_owned = lambda p: True  # type: ignore[method-assign]
        self.collector._is_world_writable = lambda p: False  # type: ignore[method-assign]
        self.assertEqual(self.collector.count_unsigned_binaries(), 0)

    def test_writable_path_proxy_malicious(self):
        base_mod.psutil.process_iter = make_process_iter([
            FakeProc(exe='/usr/bin/bash'),
            FakeProc(exe='/tmp/dropper'),
        ])
        self.collector._is_root_owned = lambda p: True  # type: ignore[method-assign]
        self.collector._is_world_writable = lambda p: False  # type: ignore[method-assign]
        # /tmp/dropper lives in an unusual exec dir → counts.
        self.assertEqual(self.collector.count_unsigned_binaries(), 1)


class UnsignedBinariesMacTest(unittest.TestCase):
    def setUp(self):
        self.collector = MacOSCollector()
        self._orig = base_mod.psutil.process_iter

    def tearDown(self):
        base_mod.psutil.process_iter = self._orig

    def test_codesign_helper_monkeypatched(self):
        base_mod.psutil.process_iter = make_process_iter([
            FakeProc(exe='/usr/bin/bash'),
            FakeProc(exe='/Applications/Evil.app/evil'),
            FakeProc(exe='/usr/bin/ssh'),
        ])
        # Only the Evil.app binary fails verification.
        def fake_verify(exe):
            return 'evil' not in exe

        self.collector._codesign_verify = fake_verify  # type: ignore[method-assign]
        self.assertEqual(self.collector.count_unsigned_binaries(), 1)


class HiddenFilesTest(unittest.TestCase):
    def setUp(self):
        self.collector = LinuxCollector()
        self.tmp = tempfile.mkdtemp()

    def tearDown(self):
        for n in os.listdir(self.tmp):
            try:
                os.remove(os.path.join(self.tmp, n))
            except OSError:
                pass
        os.rmdir(self.tmp)

    def _point_at_tmp(self):
        self.collector._hidden_scan_dirs = lambda: [self.tmp]  # type: ignore[method-assign]

    def test_only_suspicious_hidden_counts(self):
        # Suspicious: recent hidden executable.
        evil = os.path.join(self.tmp, '.payload.sh')
        with open(evil, 'w') as f:
            f.write('#!/bin/sh\n')
        os.chmod(evil, 0o755)

        # Benign: stale, non-executable plain dotfile.
        stale = os.path.join(self.tmp, '.bashrc')
        with open(stale, 'w') as f:
            f.write('export X=1\n')
        os.chmod(stale, 0o644)
        old = time.time() - 7 * 24 * 3600
        os.utime(stale, (old, old))

        self._point_at_tmp()
        self.assertEqual(self.collector.count_hidden_files(), 1)

    def test_non_hidden_ignored(self):
        plain = os.path.join(self.tmp, 'visible.sh')
        with open(plain, 'w') as f:
            f.write('x\n')
        os.chmod(plain, 0o755)
        self._point_at_tmp()
        self.assertEqual(self.collector.count_hidden_files(), 0)

    def test_missing_dir_is_safe(self):
        self.collector._hidden_scan_dirs = (  # type: ignore[method-assign]
            lambda: ['/nonexistent/path/xyz']
        )
        self.assertEqual(self.collector.count_hidden_files(), 0)


if __name__ == '__main__':
    unittest.main()
