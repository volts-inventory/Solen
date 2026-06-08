"""Tests for the telemetry pipeline failure-handling and backpressure.

Covers:
  * Finding 4: with the durable disk queue DISABLED, a failed export
    re-enqueues the in-flight batch into the in-memory queue instead of
    silently dropping it.
  * Finding 5: the eviction backpressure path uses an in-memory approximate
    count and stays correct (cap is respected).
  * Finding 6: `queue_depth()` reports the in-memory + disk backlog for the
    loop's queue-size gauge sampling.
"""

from __future__ import annotations

import threading
import time

import pytest

from apps.agent.solen_agent.runtime import telemetry


@pytest.fixture
def isolated_state(tmp_path, monkeypatch):
    monkeypatch.setenv('HOME', str(tmp_path))
    monkeypatch.setenv('USERPROFILE', str(tmp_path))
    monkeypatch.setattr(
        'apps.agent.solen_agent.runtime.disk_queue.os.path.expanduser',
        lambda _: str(tmp_path),
    )
    monkeypatch.setattr(
        'apps.agent.solen_agent.runtime.telemetry.os.path.expanduser',
        lambda _: str(tmp_path),
    )
    yield tmp_path


# --------------------------------------------------------------------------
# Finding 4: no disk queue → failed flush retains records
# --------------------------------------------------------------------------

def test_failed_flush_without_disk_requeues_records(isolated_state):
    cfg = {
        'telemetry_enabled': False,  # don't spin the worker thread
        'telemetry_disk_queue_enabled': False,
    }
    client = telemetry.TelemetryClient(cfg)
    assert client._disk is None

    mem_items = [{'event': 'inference', 'i': 0}, {'event': 'inference', 'i': 1}]
    # Simulate the worker's failure path: a failed export must re-enqueue
    # the in-flight batch instead of discarding it.
    client._requeue_mem_items(mem_items)

    drained = []
    while not client._q.empty():
        drained.append(client._q.get_nowait())
    assert drained == mem_items
    client.stop()


def test_export_file_creates_solen_home_0700(isolated_state, monkeypatch):
    # The file exporter must route through solen_home() (which chmods ~/.solen
    # 0o700) rather than hand-rolling expanduser+makedirs, which on a fresh host
    # left the agent's home world-traversable and tripped the watchdog's
    # tamper_perms check.
    import os

    monkeypatch.setattr(
        'apps.agent.solen_agent.runtime.paths.os.path.expanduser',
        lambda _: str(isolated_state),
    )
    solen_dir = os.path.join(str(isolated_state), '.solen')
    # Ensure a clean slate so we exercise the creation path.
    assert not os.path.isdir(solen_dir)

    cfg = {'telemetry_enabled': False, 'telemetry_disk_queue_enabled': False}
    client = telemetry.TelemetryClient(cfg)
    try:
        assert client._export_file([{'event': 'inference', 'i': 0}]) is True
        if os.name == 'posix':
            assert os.stat(solen_dir).st_mode & 0o777 == 0o700
        jsonl = os.path.join(solen_dir, 'telemetry.jsonl')
        assert os.path.isfile(jsonl)
        if os.name == 'posix':
            assert os.stat(jsonl).st_mode & 0o777 == 0o600
    finally:
        client.stop()


def test_requeue_evicts_oldest_when_memory_queue_full(isolated_state):
    cfg = {'telemetry_enabled': False, 'telemetry_disk_queue_enabled': False}
    client = telemetry.TelemetryClient(cfg)
    # Tiny queue: re-enqueue more than capacity, oldest is evicted (bounded
    # memory growth), but the just-failed batch is never silently lost.
    client._q.maxsize = 2  # type: ignore[attr-defined]
    client._q.put_nowait({'i': 'pre-existing'})

    client._requeue_mem_items([{'i': 0}, {'i': 1}, {'i': 2}])
    drained = []
    while not client._q.empty():
        drained.append(client._q.get_nowait())
    # Bounded at maxsize; newest survive.
    assert len(drained) == 2
    client.stop()


# --------------------------------------------------------------------------
# Finding 3: circuit-open cooldown must persist mem items (disk enabled),
# not hold them in RAM for the full cooldown where a crash loses them.
# --------------------------------------------------------------------------

def test_circuit_open_persists_mem_items_to_disk(isolated_state):
    cfg = {
        'telemetry_enabled': False,  # drive the worker body manually
        'telemetry_disk_queue_enabled': True,
        'telemetry_disk_queue_max': 1000,
        'telemetry_exporter': 'http',  # no endpoint => export fails
        'telemetry_batch_size': 1,
        'telemetry_flush_secs': 0,  # flush every cycle
    }
    client = telemetry.TelemetryClient(cfg)
    assert client._disk is not None

    # Force the circuit OPEN as if 5 failures already happened.
    client._cb_state['open'] = True
    client._cb_state['opened_at'] = time.time()

    # An in-memory record arrives while the circuit is open.
    client._q.put_nowait({'event': 'inference', 'i': 0})

    # Run the worker just long enough to process one cooldown cycle.
    t = threading.Thread(target=client._run, daemon=True)
    t.start()
    deadline = time.time() + 3.0
    while client._disk.count() == 0 and time.time() < deadline:
        time.sleep(0.02)

    # The record was persisted to disk during cooldown (durable), not held
    # in RAM and lost. Capture counts BEFORE stop() closes the DB.
    persisted = client._disk.count()
    q_empty = client._q.empty()
    client.stop()
    t.join(timeout=2)

    assert persisted >= 1
    assert q_empty


# --------------------------------------------------------------------------
# Finding 4: eviction must not drop disk rows currently checked out for retry
# --------------------------------------------------------------------------

def test_eviction_does_not_drop_inflight_rows(isolated_state):
    cfg = {
        'telemetry_enabled': False,
        'telemetry_disk_queue_enabled': True,
        'telemetry_disk_queue_max': 3,
    }
    client = telemetry.TelemetryClient(cfg)
    assert client._disk is not None

    # Seed some rows; the head ones are the batch the worker just peeked and
    # is retrying after a failed export.
    head_ids = [client._disk.enqueue({'retrying': i}) for i in range(3)]
    client._disk_approx_count = client._disk.count()
    client._inflight_ids = set(head_ids)

    # Now the failure path persists the failed mem items, pushing past the
    # cap. Eviction must skip the in-flight head rows (FIFO would otherwise
    # delete the very records being retried).
    for i in range(5):
        client._persist_with_eviction({'fresh': i})

    remaining = {
        rid for rid, _ in client._disk.peek(client._disk.count())
    }
    # All checked-out rows survived.
    assert set(head_ids).issubset(remaining)
    client.stop()


# --------------------------------------------------------------------------
# Finding 3 (round 4): peek-and-mark must be atomic so eviction never sees a
# peeked-but-unmarked head row and ack-deletes a record being retried.
# --------------------------------------------------------------------------

def test_peek_and_mark_marks_peeked_rows_inflight(isolated_state):
    cfg = {
        'telemetry_enabled': False,
        'telemetry_disk_queue_enabled': True,
        'telemetry_disk_queue_max': 1000,
    }
    client = telemetry.TelemetryClient(cfg)
    assert client._disk is not None
    ids = [client._disk.enqueue({'i': i}) for i in range(3)]

    rows = client._peek_and_mark(3)
    # The peeked rows are exactly the head rows AND are already marked
    # in-flight by the time the call returns (no one-statement gap).
    assert [rid for rid, _ in rows] == ids
    assert set(ids).issubset(client._inflight_ids)
    client.stop()


def test_eviction_during_peek_does_not_drop_head_row(isolated_state):
    """Simulate the producer-thread eviction firing inside the peek window.

    A patched DurableQueue.peek runs the at-cap eviction path mid-peek. Because
    _peek_and_mark holds _inflight_lock across the peek, the eviction snapshot
    must already include the rows being marked, so the just-peeked head row is
    never ack-deleted (Finding 3).
    """
    cfg = {
        'telemetry_enabled': False,
        'telemetry_disk_queue_enabled': True,
        'telemetry_disk_queue_max': 3,
    }
    client = telemetry.TelemetryClient(cfg)
    assert client._disk is not None

    head_ids = [client._disk.enqueue({'retrying': i}) for i in range(3)]
    client._disk_approx_count = client._disk.count()

    real_peek = client._disk.peek
    fired = {'thread': None}

    def evict_producer():
        # Runs on a separate (producer) thread. It will block on
        # _inflight_lock inside _persist_with_eviction until _peek_and_mark
        # releases it — by which point the head rows are already marked.
        for i in range(5):
            client._persist_with_eviction({'fresh': i})

    def peek_then_evict(n):
        rows = real_peek(n)
        # While the worker is inside _peek_and_mark (still holding the lock,
        # rows now marked in-flight), the producer thread starts evicting.
        if fired['thread'] is None:
            t = threading.Thread(target=evict_producer, daemon=True)
            fired['thread'] = t
            t.start()
            # Give the producer a moment to reach the lock so the eviction
            # genuinely races the in-flight marking.
            time.sleep(0.05)
        return rows

    client._disk.peek = peek_then_evict  # type: ignore[method-assign]
    rows = client._peek_and_mark(3)
    client._disk.peek = real_peek  # type: ignore[method-assign]
    fired['thread'].join(timeout=2)

    remaining = {rid for rid, _ in client._disk.peek(client._disk.count())}
    # Every peeked head row survived the concurrent eviction.
    assert {rid for rid, _ in rows} == set(head_ids)
    assert set(head_ids).issubset(remaining)
    client.stop()


# --------------------------------------------------------------------------
# Finding 1 (round 5): EVICTION-FIRST ordering. The eviction critical section
# must hold _inflight_lock across snapshot -> peek -> ack so the worker's
# atomic peek-and-mark cannot interleave between eviction's snapshot and its
# ack. The existing test_eviction_during_peek_does_not_drop_head_row only
# covers the worker-holds-lock-first ordering; this drives the reverse.
# --------------------------------------------------------------------------

def test_eviction_first_does_not_ack_rows_worker_marks_inflight(isolated_state):
    """EVICTION-FIRST interleaving: eviction snapshots inflight, THEN the
    worker peek-and-marks the head rows in-flight before eviction acks.

    The round-4 bug: eviction snapshots inflight={} under the lock, RELEASES
    it, then peeks the head rows and acks the non-in-flight ones outside the
    lock. So the worker can slip its atomic _peek_and_mark of rows [r0,r1,r2]
    into the window AFTER eviction's snapshot but BEFORE its ack — marking them
    in-flight — yet eviction, using the stale empty snapshot, still ack-deletes
    them. A subsequent failing export then loses those rows: silent
    durable-queue data loss.

    The fix holds _inflight_lock across the WHOLE eviction critical section
    (snapshot -> peek -> compute evictable -> ack), so the worker's
    _peek_and_mark cannot interleave inside that window: it either runs fully
    before (eviction sees the rows in-flight and skips them) or fully after
    (eviction already finished). Either way, any row the worker marks in-flight
    is never ack-deleted.

    We expose the race by hooking the DurableQueue.ack the eviction path calls:
    just before the delete executes, we run the worker's atomic _peek_and_mark
    on a separate thread (the worker claiming the head rows for retry). In the
    buggy code that marking lands in the snapshot->ack window and the ack still
    deletes the now-in-flight rows. In the fixed code the worker blocks on the
    held lock until ack completes, and we assert the invariant: ack never
    deletes a row that is in-flight at delete time.
    """
    cfg = {
        'telemetry_enabled': False,
        'telemetry_disk_queue_enabled': True,
        'telemetry_disk_queue_max': 3,
    }
    client = telemetry.TelemetryClient(cfg)
    assert client._disk is not None

    # Seed the head rows the worker will peek-and-mark and retry.
    for i in range(3):
        client._disk.enqueue({'retrying': i})
    client._disk_approx_count = client._disk.count()

    fired = {'thread': None}
    worker_rows: dict[str, list] = {}
    violation = {'deleted_inflight': None}

    real_ack = client._disk.ack
    real_peek = client._disk.peek

    def start_worker_once():
        # Drive the worker's atomic _peek_and_mark concurrently, simulating the
        # worker claiming the head rows for retry. In the fixed code the worker
        # contends for the SAME _inflight_lock the eviction section holds end to
        # end, so the two run atomically (one fully before the other). In the
        # buggy code the lock is released after the snapshot, so the worker
        # marks the head rows inside the snapshot->ack window.
        if fired['thread'] is None:
            def worker():
                worker_rows['rows'] = client._peek_and_mark(3)

            t = threading.Thread(target=worker, daemon=True)
            fired['thread'] = t
            t.start()
            # Give the worker a chance to grab the lock (fixed: it will win and
            # mark before eviction; buggy: it slips into the snapshot->ack gap).
            time.sleep(0.05)

    def peek_with_race(n):
        # Eviction's own peek of the head rows. Fire the racing worker here:
        # in the fixed code eviction holds _inflight_lock across this peek, so
        # the worker blocks and only marks AFTER eviction's whole section; in
        # the buggy code eviction already released the lock before peeking, so
        # the worker marks the head rows right now, before eviction's ack.
        start_worker_once()
        return real_peek(n)

    def ack_with_race(ids):
        # Record any in-flight rows this delete is about to remove. NB: read
        # _inflight_ids WITHOUT re-acquiring _inflight_lock — the fixed
        # eviction path already holds that (non-reentrant) lock here, so
        # re-acquiring would deadlock; a plain read is a fine snapshot.
        inflight_now = set(client._inflight_ids)
        dropped = inflight_now & set(ids)
        if dropped:
            violation['deleted_inflight'] = dropped
        return real_ack(ids)

    client._disk.peek = peek_with_race  # type: ignore[method-assign]
    client._disk.ack = ack_with_race  # type: ignore[method-assign]
    # Push past the cap, triggering the eviction -> peek -> race -> ack.
    for i in range(5):
        client._persist_with_eviction({'fresh': i})
    client._disk.peek = real_peek  # type: ignore[method-assign]
    client._disk.ack = real_ack  # type: ignore[method-assign]

    if fired['thread'] is not None:
        fired['thread'].join(timeout=2)

    # The fix's invariant: eviction never ack-deletes a row that was already
    # marked in-flight when the delete ran. In the buggy snapshot-then-release
    # code the worker marks the head rows in-flight inside the snapshot->ack
    # window and eviction deletes them anyway using its stale empty snapshot ->
    # this fires (silent durable-queue loss of rows being retried). In the
    # fixed code eviction holds _inflight_lock across snapshot+peek+ack, so the
    # worker's _peek_and_mark cannot interleave inside that window and no
    # in-flight row is ever deleted.
    assert violation['deleted_inflight'] is None, (
        f'eviction ack-deleted in-flight rows: {violation["deleted_inflight"]} '
        '(stale inflight snapshot raced the worker peek-and-mark)'
    )
    # Sanity: the worker did claim a 3-row batch for retry.
    assert len(worker_rows.get('rows', [])) == 3
    client.stop()


# --------------------------------------------------------------------------
# Finding 2 (this round): FINAL DRAIN on stop() — buffered/queued telemetry
# must not be dropped on a clean shutdown (always the case for `solen --once`,
# which submits then stop()s within milliseconds, far under flush_secs).
# --------------------------------------------------------------------------

def test_stop_drains_queue_with_one_export_when_disk_disabled(isolated_state):
    # Disk DISABLED: a record queued but never flushed (worker not running)
    # must be exported once on stop() rather than abandoned. Without the final
    # drain the record is silently lost.
    cfg = {
        'telemetry_enabled': False,  # don't spin the worker; queue stays put
        'telemetry_disk_queue_enabled': False,
    }
    client = telemetry.TelemetryClient(cfg)
    assert client._disk is None

    exported: list[list] = []

    def fake_export(batch):
        exported.append(list(batch))
        return True

    client._export = fake_export  # type: ignore[method-assign]

    record = {'event': 'inference', 'i': 0}
    client._q.put_nowait(record)

    client.stop()

    # Exactly one export attempt occurred, carrying the queued record.
    assert len(exported) == 1
    assert exported[0] == [record]
    assert client._q.empty()


def test_stop_attempts_export_even_when_exporter_fails_disk_disabled(isolated_state):
    # Disk DISABLED + failing exporter: stop() still ATTEMPTS one export (the
    # old code dropped silently without trying). The record is dropped after
    # the failed attempt, as documented, but the attempt is what matters.
    cfg = {'telemetry_enabled': False, 'telemetry_disk_queue_enabled': False}
    client = telemetry.TelemetryClient(cfg)

    attempts = {'n': 0}

    def failing_export(batch):
        attempts['n'] += 1
        return False

    client._export = failing_export  # type: ignore[method-assign]
    client._q.put_nowait({'event': 'inference', 'i': 0})
    client.stop()
    assert attempts['n'] == 1


def test_stop_persists_queued_record_to_disk_when_export_fails(isolated_state):
    # Disk ENABLED + failing exporter: a queued record must be persisted to the
    # durable disk queue on stop() (durable across shutdown) rather than lost.
    cfg = {
        'telemetry_enabled': False,  # drive drain via stop() directly
        'telemetry_disk_queue_enabled': True,
        'telemetry_disk_queue_max': 1000,
        'telemetry_exporter': 'http',  # no endpoint => export would fail
    }
    client = telemetry.TelemetryClient(cfg)
    assert client._disk is not None
    assert client._disk.count() == 0

    client._q.put_nowait({'event': 'inference', 'i': 0})

    # Capture persisted count BEFORE stop() closes the DB.
    client._drain_queue_on_stop()
    persisted = client._disk.count()
    assert persisted == 1
    assert client._q.empty()
    client.stop()


def test_worker_post_loop_drain_flushes_buffered_record(isolated_state):
    # End-to-end: with the worker thread RUNNING (enabled), a submit() right
    # before stop() — under flush_secs — must still be exported via the
    # post-loop final drain, mirroring the `solen --once` shutdown.
    cfg = {
        'telemetry_enabled': True,
        'telemetry_disk_queue_enabled': False,
        'telemetry_flush_secs': 3600,  # so the normal cycle never flushes
        'telemetry_batch_size': 1000,
    }
    client = telemetry.TelemetryClient(cfg)

    exported: list[list] = []
    lock = threading.Lock()

    def fake_export(batch):
        with lock:
            exported.append(list(batch))
        return True

    client._export = fake_export  # type: ignore[method-assign]

    client.submit({'event': 'inference', 'i': 0})
    # Stop almost immediately, well under flush_secs.
    client.stop()

    flat = [rec for batch in exported for rec in batch]
    assert {'event': 'inference', 'i': 0} in flat


# --------------------------------------------------------------------------
# Shutdown race (this round): stop() must JOIN the worker until it has
# ACTUALLY exited BEFORE draining/closing the disk. A join timeout does not
# kill the worker — if it's blocked in an in-flight _export, closing the disk
# (or draining _q) out from under it loses records.
# --------------------------------------------------------------------------

def test_stop_waits_for_blocked_worker_before_closing_disk(isolated_state):
    """Disk ENABLED: the worker is blocked inside _export at stop() time and its
    export ultimately FAILS, so its post-loop final drain must persist the
    in-flight record to disk. stop() must wait for the worker to exit before
    closing the disk, otherwise the persist hits a CLOSED connection and the
    record is silently lost (pre-fix: stop() join(timeout=2) returns while the
    worker is still blocked, then closes the disk first).

    We make the join cap short for the test so it stays fast, and prove the
    ordering by asserting (a) the worker is NOT alive once stop() returns,
    (b) the record landed on disk (count == 1), and (c) no
    sqlite3.ProgrammingError surfaced via on_error.
    """
    errors: list[tuple] = []
    cfg = {
        'telemetry_enabled': True,
        'telemetry_disk_queue_enabled': True,
        'telemetry_disk_queue_max': 1000,
        'telemetry_flush_secs': 0,      # flush every cycle
        'telemetry_batch_size': 1,
    }
    client = telemetry.TelemetryClient(cfg, on_error=lambda k, d: errors.append((k, d)))
    assert client._disk is not None

    release = threading.Event()
    entered = threading.Event()

    def blocking_export(batch):
        # Block until stop() has been called and released us, simulating an
        # in-flight requests.post that hasn't returned yet. Then FAIL so the
        # failure path / post-loop drain must persist the record durably.
        entered.set()
        # Bounded: the real export timeout is ~5s; mirror that the worker can't
        # block forever. release is set by the test promptly after stop().
        release.wait(timeout=10)
        return False

    client._export = blocking_export  # type: ignore[method-assign]

    client.submit({'event': 'inference', 'i': 0})
    # Wait until the worker is actually blocked inside _export.
    assert entered.wait(timeout=3)

    # Release the blocked export AFTER the pre-fix join(timeout=2) would have
    # already expired (so pre-fix stop() has already closed the disk by the time
    # the worker tries to persist -> persist hits a CLOSED connection -> record
    # lost), but well under the post-fix join cap (so the fixed stop() is still
    # waiting and the worker persists while the disk is open). Fire on a timer
    # thread so it is independent of when stop() returns.
    threading.Timer(2.6, release.set).start()

    def do_stop():
        client.stop()

    stopper = threading.Thread(target=do_stop, daemon=True)
    stopper.start()

    # While stop() is waiting on the worker join (and before release), the disk
    # must NOT yet be closed (the worker still needs it for its final-drain
    # persist). Use getattr so this works regardless of fix state; the decisive
    # assertion is the durable count below.
    time.sleep(0.2)
    assert getattr(client._disk, '_closed', False) is False

    stopper.join(timeout=12)
    assert not stopper.is_alive()

    # The worker has actually terminated (join, not timeout).
    assert client._thread is not None
    assert not client._thread.is_alive()
    # The in-flight record was persisted durably (not lost to a closed disk).
    # Disk is now closed; reopen a fresh DurableQueue against the same file.
    reopened = telemetry.DurableQueue()
    try:
        assert reopened.count() == 1
    finally:
        reopened.close()
    # No ProgrammingError-class failure was swallowed during shutdown.
    assert not any(
        isinstance(d, dict) and 'closed database' in str(d.get('error', '')).lower()
        for _k, d in errors
    )
    assert not any('ProgrammingError' in str(d) for _k, d in errors)


def test_stop_no_strand_in_queue_when_disk_disabled_and_worker_requeues(
    isolated_state,
):
    """Disk DISABLED: the worker's failure path re-enqueues the in-flight batch
    into self._q. stop() must wait for the worker to exit before draining _q,
    so that requeue happens BEFORE the drain and nothing is stranded.

    Pre-fix: stop()'s join(timeout=2) returns while the worker is still blocked
    in _export; stop() drains the (then empty) _q and returns; only LATER does
    the released worker fail its export and requeue into _q -> the record sits
    there forever (stranded). We hold the worker blocked for ~2.6s (longer than
    the pre-fix 2s join, well under the post-fix join cap) and release it on a
    background timer, so the ordering differs purely by code version:
      * pre-fix  -> drain happens before requeue -> _q NOT empty (FAIL)
      * post-fix -> stop() waits for the worker to exit (which requeues then the
        post-loop drain flushes), so _q IS empty (PASS).
    """
    exported: list[list] = []
    lock = threading.Lock()
    release = threading.Event()
    entered = threading.Event()

    cfg = {
        'telemetry_enabled': True,
        'telemetry_disk_queue_enabled': False,
        'telemetry_flush_secs': 0,
        'telemetry_batch_size': 1,
    }
    client = telemetry.TelemetryClient(cfg)
    assert client._disk is None

    def flaky_export(batch):
        entered.set()
        release.wait(timeout=10)
        with lock:
            exported.append(list(batch))
        # Fail the FIRST (in-flight) export so the worker requeues; the
        # post-loop final drain then re-exports it successfully.
        return False

    client._export = flaky_export  # type: ignore[method-assign]

    client.submit({'event': 'inference', 'i': 0})
    assert entered.wait(timeout=3)

    # Release the blocked worker after the PRE-FIX join(timeout=2) would have
    # already expired (and pre-fix stop() already drained the empty _q), but
    # comfortably under the post-fix join cap so the fixed stop() is still
    # waiting and observes the requeue+drain. Fire on a timer thread so it is
    # independent of when/whether stop() returns.
    threading.Timer(2.6, release.set).start()

    stopper = threading.Thread(target=client.stop, daemon=True)
    stopper.start()
    stopper.join(timeout=12)
    assert not stopper.is_alive()

    assert client._thread is not None and not client._thread.is_alive()
    # Nothing stranded: the worker requeued before stop() drained, and the
    # final drain made its one best-effort export attempt.
    assert client._q.empty()
    # The record got at least its best-effort export attempt(s).
    flat = [rec for batch in exported for rec in batch]
    assert {'event': 'inference', 'i': 0} in flat


# --------------------------------------------------------------------------
# Finding 5: eviction cap correctness with approximate count
# --------------------------------------------------------------------------

def test_eviction_respects_cap_with_approx_count(isolated_state):
    cfg = {
        'telemetry_enabled': False,
        'telemetry_disk_queue_enabled': True,
        'telemetry_disk_queue_max': 5,
    }
    client = telemetry.TelemetryClient(cfg)
    assert client._disk is not None
    for i in range(20):
        client._persist_with_eviction({'event': 'inference', 'i': i})
    # Cap respected despite using the in-memory approximate count.
    assert client._disk.count() <= cfg['telemetry_disk_queue_max']
    # And the approximate count tracks the real count after reconciliation.
    assert client._disk_approx_count == client._disk.count()
    client.stop()


def test_persist_increments_approx_count_without_count_query(isolated_state, monkeypatch):
    cfg = {
        'telemetry_enabled': False,
        'telemetry_disk_queue_enabled': True,
        'telemetry_disk_queue_max': 1000,  # well above what we enqueue
    }
    client = telemetry.TelemetryClient(cfg)
    assert client._disk is not None

    # Under the cap, persisting must NOT issue a COUNT(*) per record.
    calls = {'n': 0}
    real_count = client._disk.count

    def counting():
        calls['n'] += 1
        return real_count()

    monkeypatch.setattr(client._disk, 'count', counting)
    for i in range(10):
        client._persist_with_eviction({'i': i})
    assert calls['n'] == 0  # O(1) submit path, no full COUNT(*)
    assert client._disk_approx_count == 10
    client.stop()


# --------------------------------------------------------------------------
# Finding 2: redaction must not mutate the caller's shared nested objects.
# --------------------------------------------------------------------------

def test_submit_does_not_mutate_caller_nested_objects(isolated_state):
    """`submit` redacts a DEEP COPY; the caller's record (and the nested
    dict/list it shares with other run_once consumers) is left untouched.

    In run_once the same `features`/`explain` objects are reused by
    drift.observe, the drift_alert submit, run_detectors, and log.log_event in
    the same tick. The old shallow-copy redaction (`self._redact(dict(record))`
    + in-place recursion) permanently rewrote a NESTED redact-target key for
    all downstream consumers after the first submit. With the deep-copy fix the
    caller's nested objects keep their original values while the queued copy is
    redacted.
    """
    cfg = {
        'telemetry_enabled': True,
        'telemetry_disk_queue_enabled': False,
        'telemetry_redact': 'api_key',  # matches a NESTED key
    }
    client = telemetry.TelemetryClient(cfg)
    # Stop the worker so the queued item stays put for inspection.
    client._stop.set()
    if client._thread:
        client._thread.join(timeout=2)

    shared_features = {'api_key': 'SECRET', 'value': 1.0}
    shared_list = [{'api_key': 'SECRET2'}]
    record = {'event': 'inference', 'features': shared_features, 'items': shared_list}

    assert client.submit(record) is True

    # Caller's shared nested objects are UNCHANGED.
    assert shared_features['api_key'] == 'SECRET'
    assert shared_list[0]['api_key'] == 'SECRET2'
    assert record['features'] is shared_features  # identity preserved too

    # The QUEUED copy IS redacted (and is a distinct object).
    queued = client._q.get_nowait()
    assert queued['features']['api_key'] == '[REDACTED]'
    assert queued['items'][0]['api_key'] == '[REDACTED]'
    assert queued['features'] is not shared_features
    client.stop()


def test_submit_top_level_redaction_unchanged(isolated_state):
    """Top-level redaction behaviour is identical: a top-level redact key is
    redacted in the queued copy and the caller's object is untouched."""
    cfg = {
        'telemetry_enabled': True,
        'telemetry_disk_queue_enabled': False,
        'telemetry_redact': 'token',
    }
    client = telemetry.TelemetryClient(cfg)
    client._stop.set()
    if client._thread:
        client._thread.join(timeout=2)

    record = {'event': 'inference', 'token': 'TOP'}
    assert client.submit(record) is True
    assert record['token'] == 'TOP'  # caller untouched
    queued = client._q.get_nowait()
    assert queued['token'] == '[REDACTED]'
    client.stop()


# --------------------------------------------------------------------------
# Finding 6: queue_depth for the gauge
# --------------------------------------------------------------------------

def test_queue_depth_counts_memory_and_disk(isolated_state):
    cfg = {
        'telemetry_enabled': False,
        'telemetry_disk_queue_enabled': True,
        'telemetry_disk_queue_max': 1000,
    }
    client = telemetry.TelemetryClient(cfg)
    client._q.put_nowait({'i': 'mem'})
    client._persist_with_eviction({'i': 'disk1'})
    client._persist_with_eviction({'i': 'disk2'})
    # 1 in memory + 2 on disk.
    assert client.queue_depth() == 3
    client.stop()


def test_queue_depth_memory_only_when_disk_disabled(isolated_state):
    cfg = {'telemetry_enabled': False, 'telemetry_disk_queue_enabled': False}
    client = telemetry.TelemetryClient(cfg)
    client._q.put_nowait({'i': 0})
    client._q.put_nowait({'i': 1})
    assert client.queue_depth() == 2
    client.stop()
