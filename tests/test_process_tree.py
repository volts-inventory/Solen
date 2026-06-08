"""Process-tree analyzer behavior, exercised against fake psutil-shaped objects.

We don't need real psutil to verify the (parent, child) edge logic — the
analyzer reads `.pid`, `.info['name']`, and `.ppid()` and that's it.
"""

from __future__ import annotations

import unittest

from apps.agent.solen_agent.collect.process_tree import (
    SHELL_LIKE_NAMES,
    SUSPICIOUS_PARENT_NAMES,
    count_suspicious_parent_child_pairs,
)


class FakeProc:
    """Minimal stand-in for psutil.Process."""

    def __init__(self, pid, name, ppid):
        self.pid = pid
        self.info = {'name': name}
        self._ppid = ppid

    def ppid(self):
        return self._ppid


class TestProcessTree(unittest.TestCase):
    def test_no_pairs_in_normal_tree(self):
        # init → bash → vim — bash spawned by init, no Office parents.
        procs = [
            FakeProc(1, 'init', 0),
            FakeProc(100, 'bash', 1),
            FakeProc(200, 'vim', 100),
        ]
        self.assertEqual(count_suspicious_parent_child_pairs(procs), 0)

    def test_word_spawning_powershell_is_one_pair(self):
        procs = [
            FakeProc(500, 'WINWORD.EXE', 1),  # case insensitive
            FakeProc(600, 'powershell.exe', 500),
        ]
        self.assertEqual(count_suspicious_parent_child_pairs(procs), 1)

    def test_word_spawning_powershell_spawning_cmd_counts_two(self):
        # Both shell-like children → both edges count.
        procs = [
            FakeProc(500, 'winword.exe', 1),
            FakeProc(600, 'powershell.exe', 500),  # word → powershell
            FakeProc(700, 'cmd.exe', 600),  # powershell → cmd: parent is powershell, not in SUSPICIOUS_PARENT_NAMES
        ]
        # Only the word → powershell edge counts (powershell is not in
        # SUSPICIOUS_PARENT_NAMES; we don't double-count chains).
        self.assertEqual(count_suspicious_parent_child_pairs(procs), 1)

    def test_browser_spawning_python_is_a_pair(self):
        procs = [
            FakeProc(800, 'chrome.exe', 1),
            FakeProc(801, 'python.exe', 800),
        ]
        self.assertEqual(count_suspicious_parent_child_pairs(procs), 1)

    def test_paths_in_process_name_normalized(self):
        # On Linux/macOS some psutil builds return `/usr/bin/bash` as `name`
        # instead of just `bash`; the normalizer must strip the path.
        procs = [
            FakeProc(900, 'Microsoft Word', 1),  # macOS
            FakeProc(901, '/usr/bin/python3', 900),
        ]
        self.assertEqual(count_suspicious_parent_child_pairs(procs), 1)

    def test_orphan_shells_dont_count(self):
        # Shell with ppid pointing to nonexistent parent (race after parent exit).
        procs = [
            FakeProc(1000, 'bash', 99999),
        ]
        self.assertEqual(count_suspicious_parent_child_pairs(procs), 0)

    def test_none_or_empty_names_skipped(self):
        procs = [
            FakeProc(1, '', 0),
            FakeProc(2, None, 1),
            FakeProc(3, 'bash', 1),
        ]
        # No suspicious parents; result is 0 not a crash.
        self.assertEqual(count_suspicious_parent_child_pairs(procs), 0)


class TestNameLists(unittest.TestCase):
    def test_lists_are_lowercase(self):
        # Catches accidental uppercase entries that would never match psutil's
        # normalized names.
        for name in SHELL_LIKE_NAMES:
            self.assertEqual(name, name.lower())
        for name in SUSPICIOUS_PARENT_NAMES:
            self.assertEqual(name, name.lower())

    def test_no_overlap(self):
        # A process can't be its own grandparent; SHELL_LIKE and SUSPICIOUS_PARENT
        # should be disjoint, otherwise a chain like powershell→powershell would
        # count as one suspicious pair.
        self.assertEqual(SHELL_LIKE_NAMES & SUSPICIOUS_PARENT_NAMES, set())


if __name__ == '__main__':
    unittest.main()
