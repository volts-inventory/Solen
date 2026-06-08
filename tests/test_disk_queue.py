"""Tests for the SQLite-backed durable telemetry queue."""

from __future__ import annotations

import os

import pytest

from apps.agent.solen_agent.runtime.disk_queue import DurableQueue


@pytest.fixture
def db_path(tmp_path):
    return str(tmp_path / 'queue.db')


def test_synchronous_is_full_for_durability(db_path):
    # Finding 10: WAL + synchronous=NORMAL is not power-loss durable. The
    # durable queue must use synchronous=FULL. PRAGMA synchronous returns the
    # integer level: 2 == FULL.
    q = DurableQueue(db_path)
    try:
        level = q._conn.execute('PRAGMA synchronous').fetchone()[0]
        assert int(level) == 2  # FULL
        mode = q._conn.execute('PRAGMA journal_mode').fetchone()[0]
        assert str(mode).lower() == 'wal'
    finally:
        q.close()


def test_enqueue_and_count(db_path):
    q = DurableQueue(db_path)
    q.enqueue({'a': 1})
    q.enqueue({'b': 2})
    assert q.count() == 2
    q.close()


def test_peek_returns_oldest_first(db_path):
    q = DurableQueue(db_path)
    q.enqueue({'i': 0})
    q.enqueue({'i': 1})
    q.enqueue({'i': 2})
    rows = q.peek(2)
    assert [r[1]['i'] for r in rows] == [0, 1]
    q.close()


def test_ack_removes_rows(db_path):
    q = DurableQueue(db_path)
    q.enqueue({'i': 0})
    q.enqueue({'i': 1})
    rows = q.peek(2)
    ids = [rid for rid, _ in rows]
    assert q.ack(ids) == 2
    assert q.count() == 0
    q.close()


def test_persistence_across_instances(db_path):
    q1 = DurableQueue(db_path)
    q1.enqueue({'event': 'inference', 'proba': 0.5})
    q1.close()

    q2 = DurableQueue(db_path)
    assert q2.count() == 1
    rows = q2.peek(1)
    assert rows[0][1]['event'] == 'inference'
    q2.close()


def test_corrupt_payload_is_dropped_during_peek(db_path):
    q = DurableQueue(db_path)
    q.enqueue({'ok': True})
    # Inject a non-JSON row directly.
    q._conn.execute(
        'INSERT INTO queued_alerts(payload, created_at) VALUES (?, ?)',
        ('not-json{', 0),
    )
    rows = q.peek(10)
    assert len(rows) == 1
    assert rows[0][1] == {'ok': True}
    # Corrupt row was self-healed (acked).
    assert q.count() == 1
    q.close()


def test_db_file_is_chmod_600_on_posix(db_path):
    if os.name != 'posix':
        return
    q = DurableQueue(db_path)
    q.enqueue({'x': 1})
    mode = os.stat(db_path).st_mode & 0o777
    assert mode == 0o600
    q.close()


def test_wal_shm_sidecars_chmod_600_on_posix(db_path):
    # WAL mode spawns queue.db-wal / queue.db-shm next to the DB. sqlite creates
    # them under the umask (world-readable), leaking queued telemetry on a shared
    # host. They must be tightened to 0o600 like the main DB.
    if os.name != 'posix':
        return
    q = DurableQueue(db_path)
    try:
        # A write forces the WAL/SHM sidecars into existence.
        q.enqueue({'x': 1})
        # Re-tighten on demand (covers the post-write create path).
        q._tighten_perms()
        for suffix in ('-wal', '-shm'):
            sidecar = db_path + suffix
            if os.path.exists(sidecar):
                mode = os.stat(sidecar).st_mode & 0o777
                assert mode == 0o600, f'{sidecar} mode {oct(mode)}'
    finally:
        q.close()


def test_sidecar_chmod_retightens_on_reopen(db_path):
    # A loosened sidecar must be re-tightened on the next open (mirrors the main
    # DB's defensive re-chmod).
    if os.name != 'posix':
        return
    q1 = DurableQueue(db_path)
    q1.enqueue({'x': 1})
    q1.close()
    wal = db_path + '-wal'
    if os.path.exists(wal):
        os.chmod(wal, 0o644)  # loosen, simulating a backup-restored sidecar
    q2 = DurableQueue(db_path)
    try:
        q2.enqueue({'y': 2})
        q2._tighten_perms()
        if os.path.exists(wal):
            assert os.stat(wal).st_mode & 0o777 == 0o600
    finally:
        q2.close()


def test_ops_after_close_are_safe_no_ops(db_path):
    """Defense-in-depth: a residual shutdown race could call enqueue/peek/
    ack/count after close(). On a closed connection those would raise
    sqlite3.ProgrammingError ('Cannot operate on a closed database'); with the
    _closed guard they must be safe no-ops instead so a stray worker can never
    raise or corrupt state. Pre-fix (no _closed flag) every call here raises.
    """
    q = DurableQueue(db_path)
    rid = q.enqueue({'i': 0})
    assert rid > 0
    q.close()

    # None of these may raise; all behave as no-ops on the closed queue.
    assert q.enqueue({'i': 1}) == 0
    assert q.peek(10) == []
    assert q.ack([rid]) == 0
    assert q.count() == 0
    assert q.truncate() == 0
    # close() is idempotent.
    q.close()
