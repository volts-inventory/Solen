"""Memory-anomaly scanner: drive scan_memory_anomalies against fake
/proc/<pid>/maps content. We point the scanner's procfs root at a temp dir
holding `<pid>/maps` (+ optional `<pid>/comm`) files."""

from __future__ import annotations

import os
import unittest
from unittest.mock import patch

from apps.agent.solen_agent.collect import memscan


def _write_proc(root: str, pid: int, maps: str, comm: str = 'victim') -> None:
    d = os.path.join(root, str(pid))
    os.makedirs(d, exist_ok=True)
    with open(os.path.join(d, 'maps'), 'w') as f:
        f.write(maps)
    with open(os.path.join(d, 'comm'), 'w') as f:
        f.write(comm + '\n')


# A clean, ordinary maps file: r-x file-backed code, rw- data, ---p guard.
_CLEAN_MAPS = (
    '00400000-00452000 r-xp 00000000 08:01 100 /usr/bin/cat\n'
    '00651000-00652000 rw-p 00051000 08:01 100 /usr/bin/cat\n'
    '7ffff7a00000-7ffff7bcd000 r-xp 00000000 08:01 200 /usr/lib/libc.so.6\n'
    '7ffffffde000-7ffffffff000 rw-p 00000000 00:00 0 [stack]\n'
    '7fffff7fd000-7fffff7fe000 r--p 00000000 00:00 0 [vvar]\n'
)


class TestMemscanAnomalies(unittest.TestCase):
    def _scan(self, root: str):
        with patch.object(memscan, '_proc_root', return_value=root):
            return memscan.scan_memory_anomalies()

    def test_rwx_flagged(self):
        with self._tmp() as root:
            _write_proc(root, 100,
                        '08000000-08001000 rwxp 00000000 00:00 0 \n')
            rows = self._scan(root)
            kinds = {r['anomaly'] for r in rows}
            self.assertIn('rwx', kinds)
            row = next(r for r in rows if r['anomaly'] == 'rwx')
            self.assertEqual(row['mitre'], 'T1055')
            self.assertEqual(row['pid'], 100)
            self.assertEqual(row['name'], 'victim')

    def test_exec_anon_flagged(self):
        with self._tmp() as root:
            _write_proc(root, 101,
                        '08000000-08001000 r-xp 00000000 00:00 0 \n')
            rows = self._scan(root)
            self.assertTrue(any(r['anomaly'] == 'exec_anon' for r in rows))
            self.assertTrue(all(r['mitre'] == 'T1620'
                                for r in rows if r['anomaly'] == 'exec_anon'))

    def test_deleted_backed_exec_flagged(self):
        with self._tmp() as root:
            _write_proc(root, 102,
                        '08000000-08001000 r-xp 00000000 08:01 7 /usr/bin/x (deleted)\n')
            rows = self._scan(root)
            self.assertTrue(any(r['anomaly'] == 'exec_deleted' for r in rows))

    def test_tmp_backed_exec_flagged(self):
        with self._tmp() as root:
            _write_proc(root, 103,
                        '08000000-08001000 r-xp 00000000 08:01 9 /tmp/payload\n')
            rows = self._scan(root)
            self.assertTrue(any(r['anomaly'] == 'exec_world_writable' for r in rows))

    def test_symlinked_backing_into_tmp_flagged(self):
        # Finding 6: an exec mapping backed by a symlink that resolves into a
        # world-writable dir must be flagged (realpath resolution), not dodged.
        import tempfile
        with tempfile.TemporaryDirectory(dir='/tmp') as real:
            target = os.path.join(real, 'payload.so')
            with open(target, 'wb') as f:
                f.write(b'x')
            link = os.path.join(real, 'link.so')
            os.symlink(target, link)
            with self._tmp() as root:
                _write_proc(root, 105,
                            f'08000000-08001000 r-xp 0 08:01 9 {link}\n')
                rows = self._scan(root)
                self.assertTrue(
                    any(r['anomaly'] == 'exec_world_writable' for r in rows)
                )

    def test_anomaly_after_budget_padding_still_flagged(self):
        # Finding 4: an attacker pads the maps file with more than
        # _MAX_LINES_PER_FILE benign read-only mappings, then places an rwx
        # region AFTER the cap. The cheap perms pre-filter must surface the
        # anomalous w/x line regardless of position.
        benign = ''.join(
            f'{i:08x}000-{i:08x}fff r--p 00000000 08:01 1 /usr/lib/pad{i}.so\n'
            for i in range(memscan._MAX_LINES_PER_FILE + 500)
        )
        anomalous = 'ffffffff000-fffffffffff rwxp 00000000 00:00 0 \n'
        with self._tmp() as root:
            _write_proc(root, 500, benign + anomalous)
            rows = self._scan(root)
            self.assertTrue(any(r['anomaly'] == 'rwx' for r in rows))

    def test_writable_padding_cannot_crowd_out_exec_line(self):
        # Finding 18: the old pre-filter keyed on any 'w', so benign rw- data
        # mappings were "prioritized" and could fill the classify budget,
        # crowding out a genuine exec-anon line. With the precise 'x'-only
        # pre-filter, a flood of rw- mappings does NOT displace the exec line.
        writable_pad = ''.join(
            f'{i:08x}000-{i:08x}fff rw-p 00000000 00:00 0 \n'
            for i in range(memscan._MAX_LINES_PER_FILE + 500)
        )
        exec_anon = 'ffffffff000-fffffffffff r-xp 00000000 00:00 0 \n'
        with self._tmp() as root:
            _write_proc(root, 501, writable_pad + exec_anon)
            rows = self._scan(root)
            self.assertTrue(any(r['anomaly'] == 'exec_anon' for r in rows))

    def test_exec_line_classification_is_capped(self):
        # Round 2 finding 3: ALL exec lines were classified unbounded (only the
        # 200k skim cap applied), so a process crafted with many tiny PROT_EXEC
        # mappings could force ~200k regex classifications per scan (a CPU-DoS
        # amplification). The exec-classify count must be bounded by
        # _MAX_EXEC_LINES_CLASSIFIED. We assert the scanner only classifies up
        # to that many exec lines by counting calls into _classify_line.
        n_exec = memscan._MAX_EXEC_LINES_CLASSIFIED + 5000
        # Benign r-x file-backed lines (execute bit set → exec pre-filter), so
        # they pass the pre-filter but yield no anomaly when classified.
        flood = ''.join(
            f'{i:08x}000-{i:08x}fff r-xp 00000000 08:01 1 /usr/lib/x{i}.so\n'
            for i in range(n_exec)
        )
        real_classify = memscan._classify_line
        calls = {'n': 0}

        def counting_classify(line):
            calls['n'] += 1
            return real_classify(line)

        with self._tmp() as root:
            _write_proc(root, 510, flood)
            with patch.object(memscan, '_classify_line', counting_classify):
                self._scan(root)
        # At most the exec cap (the rest budget is consumed by exec lines, so no
        # non-exec lines are classified here).
        self.assertLessEqual(calls['n'], memscan._MAX_EXEC_LINES_CLASSIFIED)

    def test_real_anomaly_within_exec_cap_still_found(self):
        # The cap must not hide a genuine anomaly that sits within the first
        # _MAX_EXEC_LINES_CLASSIFIED exec lines.
        pad = ''.join(
            f'{i:08x}000-{i:08x}fff r-xp 00000000 08:01 1 /usr/lib/x{i}.so\n'
            for i in range(50)
        )
        anomalous = 'ffffffff000-fffffffffff rwxp 00000000 00:00 0 \n'
        with self._tmp() as root:
            _write_proc(root, 511, pad + anomalous)
            rows = self._scan(root)
            self.assertTrue(any(r['anomaly'] == 'rwx' for r in rows))

    def test_clean_maps_yields_nothing(self):
        with self._tmp() as root:
            _write_proc(root, 104, _CLEAN_MAPS)
            self.assertEqual(self._scan(root), [])

    def test_explicit_pids_argument(self):
        with self._tmp() as root:
            _write_proc(root, 200, '08000000-08001000 rwxp 0 00:00 0 \n')
            _write_proc(root, 201, _CLEAN_MAPS)
            with patch.object(memscan, '_proc_root', return_value=root):
                rows = memscan.scan_memory_anomalies(pids=[200])
            self.assertTrue(rows)
            self.assertTrue(all(r['pid'] == 200 for r in rows))

    def test_missing_maps_skipped(self):
        with self._tmp() as root:
            # pid dir with no maps file
            os.makedirs(os.path.join(root, '300'))
            with patch.object(memscan, '_proc_root', return_value=root):
                self.assertEqual(memscan.scan_memory_anomalies(pids=[300]), [])

    def test_non_linux_returns_empty(self):
        with patch.object(memscan, '_proc_root', return_value='/nonexistent/proc/xyz'):
            self.assertEqual(memscan.scan_memory_anomalies(), [])

    def test_malformed_lines_do_not_raise(self):
        with self._tmp() as root:
            _write_proc(root, 400, 'garbage\nshort line\n08000000 rwx\n')
            # Should simply skip unparseable lines.
            self.assertEqual(self._scan(root), [])

    # -- helper ----------------------------------------------------------
    def _tmp(self):
        import tempfile
        return tempfile.TemporaryDirectory()


if __name__ == '__main__':
    unittest.main()
