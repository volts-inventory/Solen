"""Tests for the real fanotify exec-prevention guard.

The pure decode (`parse_events`) and decision (`decide_deny`) surfaces are
tested with crafted bytes / injected hashers — no syscalls. A live end-to-end
enforcement test runs only when fanotify permission events are actually
available (Linux + CAP_SYS_ADMIN); otherwise it's skipped.
"""

from __future__ import annotations

import hashlib
import os
import shutil
import struct
import subprocess
import tempfile
import threading
import time

import pytest

from apps.agent.solen_agent.runtime import fanotify as fan_mod
from apps.agent.solen_agent.runtime import log as log_mod
from apps.agent.solen_agent.runtime.fanotify import (
    FAN_NOFD,
    FAN_OPEN_EXEC_PERM,
    FanotifyExecGuard,
    decide_deny,
    parse_events,
)

_META = struct.Struct('=IBBHQii')


@pytest.fixture(autouse=True)
def _reset_logger():
    """Close + reset the global logger after each test so the guard's
    log_event calls don't orphan a real-HOME log handle into a later test's
    ResourceWarning (filterwarnings=error)."""
    yield
    if log_mod._logger is not None:
        for h in list(log_mod._logger.handlers):
            try:
                h.close()
            except Exception:
                pass
            log_mod._logger.removeHandler(h)
        log_mod._logger = None


def _event(fd: int, pid: int = 1234, mask: int = FAN_OPEN_EXEC_PERM) -> bytes:
    return _META.pack(_META.size, 3, 0, _META.size, mask, fd, pid)


# --- parse_events ----------------------------------------------------------

def test_parse_single_event():
    out = parse_events(_event(7, pid=99))
    assert len(out) == 1
    assert out[0]['fd'] == 7
    assert out[0]['pid'] == 99
    assert out[0]['mask'] == FAN_OPEN_EXEC_PERM


def test_parse_multiple_events():
    out = parse_events(_event(7) + _event(8) + _event(9))
    assert [e['fd'] for e in out] == [7, 8, 9]


def test_parse_truncated_tail_is_ignored():
    buf = _event(7) + b'\x00\x03'  # a complete event + a stray partial header
    out = parse_events(buf)
    assert len(out) == 1
    assert out[0]['fd'] == 7


def test_parse_empty_and_garbage():
    assert parse_events(b'') == []
    assert parse_events(b'\x01\x02\x03') == []  # shorter than one metadata


def test_parse_zero_event_len_does_not_loop():
    # A bogus event_len of 0 must terminate, not spin forever.
    bogus = struct.pack('=IBBHQii', 0, 3, 0, _META.size, FAN_OPEN_EXEC_PERM, 5, 1)
    assert parse_events(bogus) == []


# --- decide_deny -----------------------------------------------------------

def _never_hash(_path):  # pragma: no cover - shouldn't be called
    raise AssertionError('hash_fn must not be called for path-only matches')


def test_decide_allows_unknown_path():
    deny, reason = decide_deny('/usr/bin/ls', ('/tmp/',), frozenset(), _never_hash)
    assert deny is False and reason is None


def test_decide_denies_path_prefix():
    deny, reason = decide_deny('/tmp/evil', ('/tmp/', '/dev/shm/'), frozenset(), _never_hash)
    assert deny is True
    assert reason.startswith('blocked_path:')


def test_decide_normalizes_backslashes_symmetrically():
    """Finding 5: decide_deny must apply the same replace('\\\\','/').lower()
    as set_blocklist, so a backslash path can't dodge a /-normalized prefix."""
    # The blocklist is stored '/'-normalized (set_blocklist does this); a path
    # arriving with backslashes must still match.
    deny, reason = decide_deny(
        'C:\\Windows\\Temp\\evil.exe',
        ('c:/windows/temp/',),
        frozenset(),
        _never_hash,
    )
    assert deny is True
    assert reason.startswith('blocked_path:')


def test_decide_denies_matching_hash():
    deny, reason = decide_deny(
        '/opt/app/bin', (), frozenset({'abc123'}), lambda p: 'ABC123'
    )
    assert deny is True
    assert reason.startswith('blocked_sha256:')


def test_decide_allows_non_matching_hash():
    deny, _ = decide_deny('/opt/app/bin', (), frozenset({'abc123'}), lambda p: 'deadbeef')
    assert deny is False


def test_decide_fails_open_on_hash_error():
    def boom(_p):
        raise OSError('unreadable')

    deny, _ = decide_deny('/opt/app/bin', (), frozenset({'abc123'}), boom)
    assert deny is False  # never block when we can't decide


def test_decide_none_path_still_hashes_and_denies():
    # Finding 1: a failed readlink (path is None) must NOT skip the hash check
    # while a blocklist is active. The hash comes from the event fd, not the
    # path, so a known-bad hash still DENIES even with an unresolved path.
    deny, reason = decide_deny(
        None, ('/tmp/',), frozenset({'abc123'}), lambda _p: 'ABC123'
    )
    assert deny is True
    assert reason.startswith('blocked_sha256:')


def test_decide_none_path_no_hashes_allows():
    # With no hash blocklist and an unresolved path there's nothing to match,
    # so it fails OPEN (path-prefix needs a resolved path).
    deny, _ = decide_deny(None, ('/tmp/',), frozenset(), _never_hash)
    assert deny is False


def test_decide_none_path_fails_open_on_hash_error():
    def boom(_p):
        raise OSError('unreadable')

    deny, _ = decide_deny(None, (), frozenset({'abc123'}), boom)
    assert deny is False  # hashing failed -> ALLOW


# --- _hash_fd: size cap (finding 3) + event-fd hashing (finding 9) ---------

def test_hash_fd_hashes_event_fd_inode():
    # Finding 9: hashing reads the bytes behind the event fd, matching a
    # straight sha256 of the file contents.
    guard = FanotifyExecGuard(marks=[])
    with tempfile.NamedTemporaryFile('wb', delete=False) as f:
        f.write(b'real-bytes')
        path = f.name
    try:
        fd = os.open(path, os.O_RDONLY)
        try:
            digest = guard._hash_fd(fd)
        finally:
            os.close(fd)
        assert digest == hashlib.sha256(b'real-bytes').hexdigest()
    finally:
        os.unlink(path)


def test_hash_fd_oversized_fails_open(monkeypatch):
    # Finding 3: a file larger than the cap is NOT hashed (returns None ->
    # ALLOW) so a huge binary can't stall the single responder thread.
    guard = FanotifyExecGuard(marks=[])
    monkeypatch.setattr(fan_mod, '_MAX_HASH_BYTES', 4)
    with tempfile.NamedTemporaryFile('wb', delete=False) as f:
        f.write(b'way-too-many-bytes')
        path = f.name
    try:
        fd = os.open(path, os.O_RDONLY)
        try:
            assert guard._hash_fd(fd) is None
        finally:
            os.close(fd)
    finally:
        os.unlink(path)


def test_hash_fd_bad_fd_returns_none():
    guard = FanotifyExecGuard(marks=[])
    assert guard._hash_fd(-1) is None


def test_hash_fd_force_rehashes_after_same_mtime_size_swap():
    # Finding 2: mtime is attacker-settable, so the (path, mtime, size) cache
    # must NOT serve a stale ALLOWED digest for a security-critical (blocklist)
    # evaluation. A same-size + same-mtime content swap must be re-hashed when
    # force=True.
    guard = FanotifyExecGuard(marks=[])
    with tempfile.NamedTemporaryFile('wb', delete=False) as f:
        f.write(b'AAAAAAAA')  # 8 bytes
        path = f.name
    try:
        st = os.stat(path)
        fixed_times = (st.st_atime_ns, st.st_mtime_ns)

        fd = os.open(path, os.O_RDONLY)
        try:
            # Prime the cache (non-forced read).
            first = guard._hash_fd(fd, force=False)
            assert first == hashlib.sha256(b'AAAAAAAA').hexdigest()
        finally:
            os.close(fd)

        # Swap contents to a SAME-SIZE payload and reset mtime/atime to the
        # original — the cache key (path, mtime_ns, size) is unchanged.
        with open(path, 'wb') as f2:
            f2.write(b'BBBBBBBB')  # also 8 bytes
        os.utime(path, ns=fixed_times)
        assert os.stat(path).st_mtime_ns == st.st_mtime_ns

        fd = os.open(path, os.O_RDONLY)
        try:
            # Non-forced would return the stale cached 'AAAA' digest.
            stale = guard._hash_fd(fd, force=False)
            assert stale == hashlib.sha256(b'AAAAAAAA').hexdigest()
            # Forced re-reads the inode and returns the real (swapped) digest.
            fresh = guard._hash_fd(fd, force=True)
            assert fresh == hashlib.sha256(b'BBBBBBBB').hexdigest()
        finally:
            os.close(fd)
    finally:
        os.unlink(path)


# --- unhashable-under-enforce (finding 3) ----------------------------------

def _oversized_fd(monkeypatch):
    """An open fd whose backing file exceeds the (monkeypatched-tiny) hash cap."""
    monkeypatch.setattr(fan_mod, '_MAX_HASH_BYTES', 4)
    f = tempfile.NamedTemporaryFile('wb', delete=False)
    f.write(b'way-too-many-bytes')
    f.close()
    return os.open(f.name, os.O_RDONLY), f.name


def test_unhashable_under_enforce_fails_open_but_observable(monkeypatch):
    # Finding 3: with an active hash blocklist, an oversized/unhashable exec is
    # ALLOWED (fail-open default) but MUST emit an observable event.
    guard = FanotifyExecGuard(marks=[])
    guard._fd = os.open(os.devnull, os.O_WRONLY)  # absorb the verdict write
    guard.set_blocklist([], ['deadbeef'])  # active hash blocklist
    event_fd, path = _oversized_fd(monkeypatch)
    emitted = []
    monkeypatch.setattr(guard, '_emit_unhashable', lambda pid, p: emitted.append((pid, p)))
    try:
        guard._handle({'fd': event_fd, 'pid': 1234, 'mask': FAN_OPEN_EXEC_PERM})
    finally:
        os.close(guard._fd)
        os.unlink(path)
    # event_fd is closed by _respond; allowed (fail-open) but counted + emitted.
    assert guard.unhashable_allowed == 1
    assert guard.allowed == 1
    assert guard.denied == 0
    assert emitted and emitted[0][0] == 1234


def test_unhashable_under_enforce_fail_closed_denies(monkeypatch):
    # Finding 3: deny_unhashable=True flips the same case to FAN_DENY.
    guard = FanotifyExecGuard(marks=[], deny_unhashable=True)
    written = []
    guard._fd = os.open(os.devnull, os.O_WRONLY)
    monkeypatch.setattr(guard, '_respond', lambda fd, resp: written.append(resp))
    guard.set_blocklist([], ['deadbeef'])
    event_fd, path = _oversized_fd(monkeypatch)
    try:
        guard._handle({'fd': event_fd, 'pid': 7, 'mask': FAN_OPEN_EXEC_PERM})
    finally:
        os.close(event_fd)
        os.close(guard._fd)
        os.unlink(path)
    assert written == [fan_mod.FAN_DENY]
    assert guard.denied == 1


def test_unhashable_without_enforce_is_silent(monkeypatch):
    # No hash blocklist active → an unhashable file is just a normal allow,
    # with no unhashable_allowed bump and no observable.
    guard = FanotifyExecGuard(marks=[])
    guard._fd = os.open(os.devnull, os.O_WRONLY)
    event_fd, path = _oversized_fd(monkeypatch)
    emitted = []
    monkeypatch.setattr(guard, '_emit_unhashable', lambda pid, p: emitted.append(p))
    try:
        guard._handle({'fd': event_fd, 'pid': 1, 'mask': FAN_OPEN_EXEC_PERM})
    finally:
        os.close(guard._fd)
        os.unlink(path)
    assert guard.unhashable_allowed == 0
    assert guard.allowed == 1
    assert emitted == []


# --- FAN_Q_OVERFLOW observability (finding 10) -----------------------------

def test_overflow_event_counted_and_logged():
    guard = FanotifyExecGuard(marks=[])
    guard._handle({'fd': FAN_NOFD, 'pid': 0, 'mask': 0})
    assert guard.overflows == 1
    # A second overflow increments again.
    guard._handle({'fd': FAN_NOFD, 'pid': 0, 'mask': 0})
    assert guard.overflows == 2


# --- stop() ordering (finding 8) -------------------------------------------

def test_stop_joins_reader_before_closing_fd():
    # Finding 8: stop() must join the reader thread BEFORE closing the fd, so
    # the reader never touches a (possibly reused) fd number. We simulate a
    # live reader thread that records whether the fd was still open when it saw
    # the stop signal.
    guard = FanotifyExecGuard(marks=[])
    r, w = os.pipe()
    guard._fd = w
    observed = {'fd_open_at_join': None}

    def reader():
        # Block until stop is signalled, then check the fd is still valid.
        guard._stop.wait(timeout=5.0)
        try:
            os.fstat(guard._fd)
            observed['fd_open_at_join'] = True
        except OSError:
            observed['fd_open_at_join'] = False

    t = threading.Thread(target=reader)
    guard._thread = t
    guard._available = True
    t.start()
    try:
        guard.stop()
        # The reader saw the fd still open at join time (closed only after).
        assert observed['fd_open_at_join'] is True
        # After stop the fd is cleared and closed.
        assert guard._fd == -1
        assert not guard.is_available()
    finally:
        for fd in (r, w):
            try:
                os.close(fd)
            except OSError:
                pass


# --- live enforcement (skipped where fanotify perm events aren't available) -

def _close_logger() -> None:
    if log_mod._logger is not None:
        for h in list(log_mod._logger.handlers):
            try:
                h.close()
            except Exception:
                pass
            log_mod._logger.removeHandler(h)
        log_mod._logger = None


def _fanotify_available() -> bool:
    # Evaluated at collection time (in the skipif below), before any per-test
    # fixture runs — so close the logger the guard's start() may have opened,
    # or its handle leaks into the first test's ResourceWarning.
    g = FanotifyExecGuard(marks=[tempfile.gettempdir()])
    g.start()
    ok = g.is_available()
    g.stop()
    _close_logger()
    return ok


@pytest.mark.skipif(
    not _fanotify_available(),
    reason='fanotify FAN_OPEN_EXEC_PERM unavailable (needs Linux + CAP_SYS_ADMIN)',
)
def test_live_exec_blocking():
    d = tempfile.mkdtemp()
    try:
        evil = os.path.join(d, 'evil')
        good = os.path.join(d, 'good')
        for p in (evil, good):
            shutil.copy('/bin/true', p)
            os.chmod(p, 0o755)

        guard = FanotifyExecGuard(marks=[d])
        guard.start()
        assert guard.is_available()
        try:
            # Path-blocklisted exec is refused before it runs.
            guard.set_blocklist([evil.lower()], [])
            time.sleep(0.2)
            with pytest.raises(PermissionError):
                subprocess.run([evil], capture_output=True)
            # A non-blocklisted binary still runs.
            assert subprocess.run([good], capture_output=True).returncode == 0

            # sha256 blocklist (the IOC-feed path) also blocks.
            with open(good, 'rb') as fh:
                h = hashlib.sha256(fh.read()).hexdigest()
            guard.set_blocklist([], [h])
            time.sleep(0.2)
            with pytest.raises(PermissionError):
                subprocess.run([good], capture_output=True)

            assert guard.denied >= 2
        finally:
            guard.stop()
        # After stop the mark is gone; the previously-blocked binary runs.
        assert subprocess.run([evil], capture_output=True).returncode == 0
    finally:
        shutil.rmtree(d, ignore_errors=True)
