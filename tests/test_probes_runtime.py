"""Agent-side probe handler unit tests.

Direct tests on `apps.agent.solen_agent.runtime.probes.execute_one` —
no backend interaction. Covers shape of the read-only probes and the
safety guards on the mutating actions.
"""

from __future__ import annotations

import errno as errno_mod
import hashlib
import os
import stat as stat_mod

from apps.agent.solen_agent.runtime import probes as probes_module


def test_processes_returns_table():
    result, error = probes_module.execute_one('probe.processes', {})
    assert error is None
    assert 'processes' in result
    assert isinstance(result['processes'], list)
    # Every row at least has a pid (None is allowed if all psutil reads denied).
    for row in result['processes']:
        assert 'pid' in row


def test_system_returns_uptime_and_hostname():
    result, error = probes_module.execute_one('probe.system', {})
    assert error is None
    assert result['hostname']
    assert isinstance(result['uptime_secs'], int)


def test_unknown_kind_errors():
    result, error = probes_module.execute_one('probe.bogus', {})
    assert result is None
    assert 'unknown' in error.lower()


def test_kill_pid_refuses_init():
    _, error = probes_module.execute_one('action.kill_pid', {'pid': 1})
    assert error is not None
    assert 'pid=1' in error or 'refusing' in error


def test_kill_pid_refuses_zero():
    _, error = probes_module.execute_one('action.kill_pid', {'pid': 0})
    assert error is not None


def test_kill_pid_refuses_self():
    _, error = probes_module.execute_one('action.kill_pid', {'pid': os.getpid()})
    assert error is not None
    assert 'own pid' in error


def test_kill_pid_rejects_unknown_signal():
    _, error = probes_module.execute_one('action.kill_pid', {'pid': 999, 'signal': 'SIGFAKE'})
    assert error is not None
    assert 'signal' in error.lower()


def test_kill_pid_handles_missing_pid():
    # Pick a high PID that almost certainly isn't running. If it happens
    # to be live we'd get permission denied or actually kill it; either
    # way the assertion below loosens to "we got a string back".
    _, error = probes_module.execute_one('action.kill_pid', {'pid': 999_999})
    assert isinstance(error, str)
    assert error  # non-empty


def test_quarantine_requires_path():
    _, error = probes_module.execute_one('action.quarantine_file', {})
    assert error == 'path required'


def test_quarantine_missing_file_errors():
    _, error = probes_module.execute_one(
        'action.quarantine_file',
        {'path': '/nope/does-not-exist.bin'},
    )
    assert error is not None
    assert 'no such file' in error


def test_quarantine_round_trip(tmp_path, monkeypatch):
    # Force the agent's quarantine dir under the temp root so we don't
    # touch the real user's home.
    monkeypatch.setenv('HOME', str(tmp_path))

    src = tmp_path / 'suspicious.bin'
    payload = b'maybe-malicious'
    src.write_bytes(payload)
    expected = hashlib.sha256(payload).hexdigest()

    result, error = probes_module.execute_one(
        'action.quarantine_file',
        {'path': str(src), 'expected_sha256': expected},
    )
    assert error is None, error
    assert result['sha256'] == expected
    assert os.path.isfile(result['quarantine_path'])
    assert not os.path.exists(src)


def test_quarantine_dry_run_preserves_file(tmp_path, monkeypatch):
    monkeypatch.setenv('HOME', str(tmp_path))
    src = tmp_path / 'preview.bin'
    src.write_bytes(b'preview-bytes')
    result, error = probes_module.execute_one(
        'action.quarantine_file',
        {'path': str(src), 'dry_run': True},
    )
    assert error is None, error
    assert result['dry_run'] is True
    assert result['size_bytes'] == len(b'preview-bytes')
    assert os.path.exists(src), 'dry-run must not move the file'
    assert not os.path.exists(result['quarantine_path'])


def test_kill_pid_dry_run_does_not_signal():
    # Pick a long-lived process that exists on the test host: our own.
    import os as _os
    import subprocess
    proc = subprocess.Popen(['sleep', '30'])
    try:
        result, error = probes_module.execute_one(
            'action.kill_pid',
            {'pid': proc.pid, 'dry_run': True},
        )
        assert error is None, error
        assert result['dry_run'] is True
        # The dry-run preview keeps pid/name but must REDACT cmdline: a
        # cmdline can carry secrets (tokens passed as args) and echoing it back
        # would turn a one-shot destructive action into a repeatable recon
        # primitive. The real kill result returns no cmdline, so this is parity.
        assert result['pid'] == proc.pid
        assert result['cmdline'] is None
        # Confirm we didn't actually kill it.
        assert _os.waitpid(proc.pid, _os.WNOHANG) == (0, 0)
    finally:
        proc.terminate()
        proc.wait(timeout=5)


def test_quarantine_sha_mismatch_refused(tmp_path, monkeypatch):
    monkeypatch.setenv('HOME', str(tmp_path))
    src = tmp_path / 'thing.bin'
    src.write_bytes(b'real-bytes')
    _, error = probes_module.execute_one(
        'action.quarantine_file',
        {'path': str(src), 'expected_sha256': 'a' * 64},
    )
    assert error is not None
    assert 'sha256 mismatch' in error
    # Original file untouched.
    assert src.read_bytes() == b'real-bytes'


def test_quarantine_refuses_system_denylist_path(tmp_path, monkeypatch):
    # Finding 1: a remote action must NOT be able to quarantine (move/delete) a
    # protected system path like /etc/shadow even if it exists.
    monkeypatch.setenv('HOME', str(tmp_path))
    _, error = probes_module.execute_one(
        'action.quarantine_file', {'path': '/etc/hostname'}
    )
    assert error is not None
    assert 'protected path' in error


def test_quarantine_refuses_symlink_to_denylisted_path(tmp_path, monkeypatch):
    # Finding 1: realpath resolution means a symlink can't smuggle a protected
    # target past the denylist.
    if os.name != 'posix':
        return
    monkeypatch.setenv('HOME', str(tmp_path))
    link = tmp_path / 'innocent.bin'
    try:
        os.symlink('/etc/hostname', str(link))
    except OSError:
        return
    _, error = probes_module.execute_one(
        'action.quarantine_file', {'path': str(link)}
    )
    assert error is not None
    assert 'protected path' in error


def test_quarantine_refuses_quarantine_dir_itself(tmp_path, monkeypatch):
    # Finding 1: refuse to re-quarantine a file already inside the quarantine
    # store (it would otherwise let an action move files back out of it).
    monkeypatch.setenv('HOME', str(tmp_path))
    qdir = probes_module._quarantine_dir()
    victim = os.path.join(qdir, 'already_here')
    with open(victim, 'wb') as f:
        f.write(b'x')
    _, error = probes_module.execute_one(
        'action.quarantine_file', {'path': victim}
    )
    assert error is not None
    assert 'quarantine dir' in error


def test_quarantine_denylist_matches_backend_policy():
    # Round 2 finding 2: the agent denylist must align with the backend's
    # _QUARANTINE_PATH_DENYLIST so the two safety layers agree. /var, /home,
    # /root and the Windows system paths were previously omitted.
    if os.name != 'posix':
        return
    for denied in ('/var/lib/x', '/home/someone/.bashrc', '/root/secret'):
        err = probes_module._quarantine_containment_error(denied)
        assert err is not None and 'protected path' in err, denied


def test_quarantine_refuses_bare_root():
    # Round 2 finding 2: a bare-root `/` target must be refused (exact match),
    # mirroring the backend's bare-root guard.
    err = probes_module._quarantine_containment_error('/')
    assert err is not None and 'protected path' in err


def test_quarantine_allows_tmp_and_opt(tmp_path):
    # The canonical quarantine-from-/tmp case (and /opt) must STILL be allowed —
    # the backend permits these, so denying them would break the feature and
    # diverge from the backend policy.
    assert probes_module._quarantine_containment_error('/tmp/evil.bin') is None
    assert probes_module._quarantine_containment_error('/opt/app/evil') is None


def test_quarantine_windows_system_path_denied():
    # Round 2 finding 2: Windows system paths are now on the agent denylist.
    err = probes_module._quarantine_containment_error('C:\\Windows\\system32\\x')
    assert err is not None and 'protected path' in err


def test_quarantine_aborts_on_inode_swap(tmp_path, monkeypatch):
    # Round 3 finding (HIGH): a leaf swap inside the pinned dir between the
    # final dir_fd-relative re-stat and the rename/unlink must abort — the
    # agent must never move/delete an inode different from the one it hashed.
    # We simulate the swap by having the pre-move re-stat report a different
    # inode. The mutation is now dir_fd-relative, so we patch `os.stat`.
    if os.name != 'posix':
        return
    monkeypatch.setenv('HOME', str(tmp_path))
    src = tmp_path / 'suspicious.bin'
    src.write_bytes(b'payload')

    real_stat = os.stat
    base = real_stat(str(src))
    armed = {'on': False}

    class _FakeStat:
        # Same (non-symlink) mode; wrong inode so the pre-move identity check
        # fails.
        st_mode = base.st_mode
        st_ino = base.st_ino + 1
        st_dev = base.st_dev

    def fake_stat(p, *, dir_fd=None, follow_symlinks=True):
        # Arm only for the pre-move re-stat (after the fd hash). The handler
        # calls os.stat(name, dir_fd=dirfd, follow_symlinks=False); match that.
        if armed['on'] and dir_fd is not None and not follow_symlinks:
            return _FakeStat()
        return real_stat(p, dir_fd=dir_fd, follow_symlinks=follow_symlinks)

    real_sha = probes_module._sha256_of_fd

    def hash_then_arm(fd):
        digest = real_sha(fd)
        armed['on'] = True
        return digest

    monkeypatch.setattr(probes_module.os, 'stat', fake_stat)
    monkeypatch.setattr(probes_module, '_sha256_of_fd', hash_then_arm)
    _, error = probes_module.execute_one(
        'action.quarantine_file', {'path': str(src)}
    )
    assert error is not None
    assert 'inode mismatch' in error
    # The original file must be left in place — nothing moved/deleted.
    assert src.read_bytes() == b'payload'


def test_quarantine_aborts_when_final_becomes_symlink(tmp_path, monkeypatch):
    # Round 3 finding: if the leaf is swapped for a symlink between the fstat
    # and the move, the final dir_fd-relative re-stat must abort rather than
    # follow it.
    if os.name != 'posix':
        return
    monkeypatch.setenv('HOME', str(tmp_path))
    src = tmp_path / 'suspicious.bin'
    src.write_bytes(b'payload')

    import stat as _stat

    real_stat = os.stat
    base = real_stat(str(src))
    armed = {'on': False}

    class _LinkStat:
        st_mode = _stat.S_IFLNK | 0o777
        st_ino = base.st_ino
        st_dev = base.st_dev

    def fake_stat(p, *, dir_fd=None, follow_symlinks=True):
        # Present the (swapped-in) symlink to the pre-move re-stat only.
        if armed['on'] and dir_fd is not None and not follow_symlinks:
            return _LinkStat()
        return real_stat(p, dir_fd=dir_fd, follow_symlinks=follow_symlinks)

    real_sha = probes_module._sha256_of_fd

    def hash_then_arm(fd):
        digest = real_sha(fd)
        armed['on'] = True
        return digest

    monkeypatch.setattr(probes_module.os, 'stat', fake_stat)
    monkeypatch.setattr(probes_module, '_sha256_of_fd', hash_then_arm)
    _, error = probes_module.execute_one(
        'action.quarantine_file', {'path': str(src)}
    )
    assert error is not None
    assert 'symlink' in error
    assert src.read_bytes() == b'payload'


def test_quarantine_dest_named_by_sha_and_mode_0400(tmp_path, monkeypatch):
    # Round 3: a normal file quarantines via dir_fd-relative rename, the dest
    # leaf is the sha256 hex, and the quarantined copy is mode 0o400.
    if os.name != 'posix':
        return
    monkeypatch.setenv('HOME', str(tmp_path))
    src = tmp_path / 'sub' / 'suspicious.bin'
    src.parent.mkdir()
    payload = b'maybe-malicious-bytes'
    src.write_bytes(payload)
    expected = hashlib.sha256(payload).hexdigest()

    result, error = probes_module.execute_one(
        'action.quarantine_file', {'path': str(src)}
    )
    assert error is None, error
    assert result['already_quarantined'] is False
    assert result['sha256'] == expected
    # Dest leaf name is exactly the sha256 hex.
    assert os.path.basename(result['quarantine_path']) == expected
    assert os.path.isfile(result['quarantine_path'])
    assert not os.path.exists(src)
    mode = stat_mod.S_IMODE(os.stat(result['quarantine_path']).st_mode)
    assert mode == 0o400


def test_quarantine_duplicate_dest_deletes_live_copy(tmp_path, monkeypatch):
    # Round 3: when the exact bytes are already quarantined, the live copy is
    # unlinked (dir_fd-relative) rather than re-moved.
    if os.name != 'posix':
        return
    monkeypatch.setenv('HOME', str(tmp_path))
    payload = b'dupe-bytes'
    digest = hashlib.sha256(payload).hexdigest()
    # Pre-seed the quarantine store with the same hash.
    qdir = probes_module._quarantine_dir()
    with open(os.path.join(qdir, digest), 'wb') as f:
        f.write(payload)

    src = tmp_path / 'live.bin'
    src.write_bytes(payload)
    result, error = probes_module.execute_one(
        'action.quarantine_file', {'path': str(src)}
    )
    assert error is None, error
    assert result['already_quarantined'] is True
    assert result['sha256'] == digest
    # Live copy removed; quarantined copy still present.
    assert not os.path.exists(src)
    assert os.path.isfile(os.path.join(qdir, digest))


def test_quarantine_refuses_intermediate_dir_symlink(tmp_path, monkeypatch):
    # Round 3 finding (HIGH): an attacker controlling an INTERMEDIATE directory
    # must not be able to redirect the move/delete. We make the resolved path's
    # parent a symlink and assert the operation is refused (O_DIRECTORY|
    # O_NOFOLLOW on the parent open rejects it).
    if os.name != 'posix':
        return
    monkeypatch.setenv('HOME', str(tmp_path))
    realdir = tmp_path / 'realdir'
    realdir.mkdir()
    src = realdir / 'suspicious.bin'
    src.write_bytes(b'payload')
    # A symlink that points at the real directory; accessing the file THROUGH
    # the symlinked parent must be refused by the O_NOFOLLOW parent open.
    linkdir = tmp_path / 'linkdir'
    try:
        os.symlink(str(realdir), str(linkdir))
    except OSError:
        return
    # NOTE: realpath() would normally collapse the symlink. To exercise the
    # parent-open guard directly we monkeypatch realpath to keep the symlinked
    # parent in the resolved path ONLY for our target, proving the O_NOFOLLOW
    # parent open is what stops the redirection (not just realpath). Other
    # realpath() callers (e.g. the install-dir check) keep real behavior.
    target_via_link = str(linkdir / 'suspicious.bin')
    real_realpath = os.path.realpath

    def fake_realpath(pth):
        if str(pth) == target_via_link:
            return target_via_link
        return real_realpath(pth)

    monkeypatch.setattr(probes_module.os.path, 'realpath', fake_realpath)
    _, error = probes_module.execute_one(
        'action.quarantine_file', {'path': target_via_link}
    )
    assert error is not None
    assert 'open parent failed' in error
    # File untouched.
    assert src.read_bytes() == b'payload'


def test_quarantine_cross_device_copy_fallback(tmp_path, monkeypatch):
    # Round 3: when os.rename raises EXDEV (cross-filesystem), fall back to a
    # pinned copy+unlink. Simulate EXDEV by making the first os.rename raise it.
    if os.name != 'posix':
        return
    monkeypatch.setenv('HOME', str(tmp_path))
    src = tmp_path / 'suspicious.bin'
    payload = b'cross-fs-bytes'
    src.write_bytes(payload)
    expected = hashlib.sha256(payload).hexdigest()

    real_rename = os.rename
    state = {'raised': False}

    def fake_rename(src_n, dst_n, *, src_dir_fd=None, dst_dir_fd=None):
        if not state['raised']:
            state['raised'] = True
            raise OSError(errno_mod.EXDEV, 'Invalid cross-device link')
        return real_rename(
            src_n, dst_n, src_dir_fd=src_dir_fd, dst_dir_fd=dst_dir_fd
        )

    monkeypatch.setattr(probes_module.os, 'rename', fake_rename)
    result, error = probes_module.execute_one(
        'action.quarantine_file', {'path': str(src)}
    )
    assert error is None, error
    assert result['sha256'] == expected
    assert not os.path.exists(src)
    qpath = result['quarantine_path']
    assert os.path.isfile(qpath)
    with open(qpath, 'rb') as f:
        assert f.read() == payload
    assert stat_mod.S_IMODE(os.stat(qpath).st_mode) == 0o400


def test_kill_pid_refuses_on_create_time_mismatch(monkeypatch):
    # Finding 2: if the operator's expected create_time doesn't match the live
    # process, refuse — the PID may have been recycled onto a new process.
    import psutil

    real_proc = psutil.Process(os.getpid())

    class _FakeProc:
        def __init__(self, pid):
            self.pid = pid

        def name(self):
            return 'victim'

        def create_time(self):
            return real_proc.create_time()

        def send_signal(self, sig):  # pragma: no cover - must not be reached
            raise AssertionError('must not signal a possibly-reused pid')

    # Use a pid that isn't our own / init so the early guards pass.
    target_pid = os.getpid() + 1
    monkeypatch.setattr(probes_module.psutil, 'Process', lambda pid: _FakeProc(pid))
    _, error = probes_module.execute_one(
        'action.kill_pid',
        {'pid': target_pid, 'expected_create_time': 0.0},
    )
    assert error is not None
    assert 'create_time mismatch' in error


def test_drain_pending_no_backend_returns_zero(monkeypatch):
    monkeypatch.delenv('SOLEN_BACKEND_URL', raising=False)
    assert probes_module.drain_pending() == 0


def test_drain_pending_handles_full_round_trip(monkeypatch, tmp_path):
    """Stub the agent identity loader and the HTTP client so we can verify
    the dispatcher: pull pending → execute → POST result."""
    # Fake identity (avoid touching ~/.solen state).
    monkeypatch.setattr(
        probes_module.enroll_module,
        'load_identity',
        lambda: {'agent_id': 'fake', 'api_key': 'k'},
    )

    posted: list[dict] = []

    class FakeResp:
        def __init__(self, status, body):
            self.status_code = status
            self._body = body
            self.text = ''

        def json(self):
            return self._body

    def fake_get(url, headers=None, params=None, timeout=None):
        return FakeResp(
            200,
            {'items': [{'id': 'p1', 'kind': 'probe.system', 'params': {}}]},
        )

    def fake_post(url, json=None, headers=None, timeout=None):
        posted.append({'url': url, 'body': json})
        return FakeResp(200, {})

    monkeypatch.setattr(probes_module.requests, 'get', fake_get)
    monkeypatch.setattr(probes_module.requests, 'post', fake_post)

    n = probes_module.drain_pending(backend_url='http://fake:8000')
    assert n == 1
    assert len(posted) == 1
    assert posted[0]['url'].endswith('/v1/agents/fake/probes/p1/result')
    assert posted[0]['body']['error'] is None
    assert 'hostname' in posted[0]['body']['result']
