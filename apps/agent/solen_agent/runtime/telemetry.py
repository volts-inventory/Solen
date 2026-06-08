"""Telemetry pipeline: pluggable exporters with batching, backpressure,
PII redaction, and an optional durable disk queue.

Design notes
------------

* The fast path is the in-memory `queue.Queue`. Every `submit()` is
  non-blocking and never raises — under backpressure we either drop the
  oldest item (file/http/syslog exporters) or persist it to disk
  (`telemetry_disk_queue_enabled`).
* The worker thread drains the in-memory queue, flushes batches via the
  selected exporter, and — when the disk queue is enabled — also
  reloads buffered records into memory each cycle so we can never get
  stuck with events on disk and an empty in-memory queue.
* `stop()` performs a bounded FINAL DRAIN before closing the disk queue.
  ORDERING GUARANTEE: it first sets the stop event and then JOINS the worker
  until it has ACTUALLY terminated (bounded by `_STOP_JOIN_TIMEOUT_SECS`, which
  comfortably exceeds the export timeout). Only after the worker has exited —
  having run its own post-loop `_final_drain` while the disk was still open —
  does `stop()` drain whatever is left in `self._q` and then close the disk.
  This ordering is load-bearing: a join *timeout* does not kill the worker, so
  if we drained/closed the disk while it was still blocked in an in-flight
  `_export`, its failure path could persist to a CLOSED SQLite connection
  (silent loss) or, with the disk disabled, re-enqueue into `self._q` after we
  already drained it (stranded records). The worker's post-loop and `stop()`
  together flush every record still in the in-memory buffer and `self._q`. With
  the disk queue enabled those records are persisted (durable across shutdown);
  with it disabled we make one best-effort export attempt. This is what makes a
  clean shutdown — in particular `solen --once`, which submits then stops within
  milliseconds, far under `flush_secs` — not silently drop the just-submitted
  record. As defense-in-depth, `DurableQueue` ops become safe no-ops once
  closed, so even a residual race can never raise or corrupt state.
* The `backend` exporter posts to the Solen control plane
  (`POST /v1/alerts/batch`) using the saved enrollment identity. Each
  record is shaped into an `AlertIn` and given a stable
  `idempotency_key` (sha256 of agent_id + the record's content), so
  retries after a network hiccup don't double-store on the server.
"""

from __future__ import annotations

import copy
import hashlib
import json
import os
import queue
import random
import socket
import threading
import time
from typing import Any
from urllib.parse import urlparse

import requests

from . import enroll as enroll_module
from .disk_queue import DurableQueue
from .log import swallow
from .paths import solen_home

# The exporters' network calls (`requests.post(..., timeout=5)`) and syslog
# sendto are the worker's only blocking operations. stop() must wait for the
# worker to ACTUALLY exit before draining/closing the disk, so we join with a
# bound that comfortably exceeds that export timeout (5s) plus a small margin
# for the worker to run its post-loop final drain. This keeps stop() bounded
# while letting an in-flight export finish so it can't touch a closed disk.
_EXPORT_TIMEOUT_SECS = 5.0
_STOP_JOIN_TIMEOUT_SECS = _EXPORT_TIMEOUT_SECS + 3.0


def _idempotency_key(agent_id: str, record: dict[str, Any]) -> str:
    """Stable hash of (agent_id, record). Used as the dedup key on the server."""
    h = hashlib.sha256()
    h.update(agent_id.encode('utf-8'))
    h.update(b'\x00')
    h.update(json.dumps(record, sort_keys=True, default=str).encode('utf-8'))
    return h.hexdigest()[:32]


class TelemetryClient:
    def __init__(self, config, on_error=None, metrics=None):
        self.enabled = bool(config.get('telemetry_enabled'))
        self.exporter = config.get('telemetry_exporter', 'file')
        self.endpoint = config.get('telemetry_endpoint')
        self.batch_size = int(config.get('telemetry_batch_size', 50))
        self.flush_secs = int(config.get('telemetry_flush_secs', 5))
        self.redact_keys = {
            k.strip()
            for k in (config.get('telemetry_redact') or '').split(',')
            if k.strip()
        }
        self.disk_queue_enabled = bool(config.get('telemetry_disk_queue_enabled'))
        self.disk_queue_max = int(config.get('telemetry_disk_queue_max', 50000))
        self.on_error = on_error
        # Optional Metrics() instance — when provided, drops and circuit-open
        # events bump the corresponding Prometheus counters in addition to
        # firing on_error.
        self.metrics = metrics

        self._q: queue.Queue = queue.Queue(maxsize=1000)
        self._stop = threading.Event()
        self._thread: threading.Thread | None = None
        self._cb_state = {
            'fail_count': 0,
            'open': False,
            'opened_at': 0.0,
        }
        self._disk: DurableQueue | None = None
        # Disk row ids the worker has peeked and is currently trying to
        # export (checked out for retry). The eviction path must NOT drop
        # these — otherwise an at-cap failure could delete the very records
        # being retried (Finding 4). Written by the worker thread, read by the
        # eviction path on the producer/loop thread, so accesses are guarded by
        # `_inflight_lock`. Crucially the peek-and-mark is done as one locked
        # operation (see `_peek_and_mark`) so eviction can never observe a row
        # that has been peeked but not yet marked in-flight (Finding 3).
        self._inflight_lock = threading.Lock()
        self._inflight_ids: set[int] = set()
        # Approximate count of rows on disk, maintained in memory so the
        # backpressure eviction check doesn't issue a full COUNT(*) per
        # submit. Seeded from the real count once at startup and kept in
        # sync on enqueue/ack; periodically reconciled against the DB.
        self._disk_approx_count = 0
        if self.disk_queue_enabled:
            self._disk = DurableQueue()
            try:
                self._disk_approx_count = self._disk.count()
            except Exception:
                self._disk_approx_count = 0

        if self.enabled:
            self._thread = threading.Thread(target=self._run, name='telemetry', daemon=True)
            self._thread.start()

    def queue_depth(self) -> int:
        """Best-effort total backlog: in-memory queue + (approx) disk rows.

        Used by the loop to feed `Metrics.set_queue_size` so backpressure /
        queue growth is observable. Never raises.
        """
        depth = 0
        try:
            depth += self._q.qsize()
        except Exception:
            pass
        if self._disk is not None:
            try:
                depth += int(self._disk_approx_count)
            except Exception:
                pass
        return depth

    def _notify_error(self, kind, details):
        if self.on_error:
            with swallow('telemetry_on_error_callback_failed'):
                self.on_error(kind, details)

    def stop(self):
        self._stop.set()
        # Wait for the worker to ACTUALLY terminate before any stop-side drain
        # or disk close. A join *timeout* does not kill the thread: the worker
        # may still be blocked inside an in-flight `_export` (requests timeout
        # ~5s). If we drained/closed the disk while it was alive, its own
        # failure path could (a) persist to a CLOSED SQLite connection — silent
        # loss — or (b, disk disabled) re-enqueue into `self._q` AFTER we
        # already drained it — stranded records. So we join with a bound that
        # comfortably exceeds the export timeout, letting the worker run its own
        # post-loop `_final_drain` (which durably handles its `mem_items` while
        # the disk is still open) before we touch anything.
        worker_alive = False
        if self._thread:
            self._thread.join(timeout=_STOP_JOIN_TIMEOUT_SECS)
            worker_alive = self._thread.is_alive()
        if worker_alive:
            # Should not happen: the worker's only blocking op is a bounded
            # export. If it somehow outlived the cap, do NOT close the disk out
            # from under it or run a disk-touching drain — prefer leaking the
            # connection to corrupting state or losing records. stop() stays
            # bounded (we already waited the cap and return now).
            self._notify_error(
                'telemetry_worker_did_not_exit',
                {'join_timeout': _STOP_JOIN_TIMEOUT_SECS},
            )
            return
        # FINAL DRAIN before closing the disk queue. The worker (now exited)
        # already flushed its own pulled buffer in its post-loop `_final_drain`;
        # here we drain records still sitting in `self._q` (never pulled) — and
        # anything left if the worker never ran (telemetry disabled). This is
        # what keeps a clean shutdown — in particular `solen --once`, which
        # submits a record then calls stop() within milliseconds, well under
        # flush_secs — from abandoning the just-submitted record. Bounded: it
        # only pulls items already queued and makes at most one export attempt.
        self._drain_queue_on_stop()
        if self._disk is not None:
            self._disk.close()

    def _drain_remaining_queue(self) -> list[dict[str, Any]]:
        """Pull every record currently in `self._q` (non-blocking). Bounded."""
        items: list[dict[str, Any]] = []
        while True:
            try:
                items.append(self._q.get_nowait())
            except queue.Empty:
                break
        return items

    def _final_drain(self, mem_items: list[dict[str, Any]]) -> None:
        """Flush all remaining telemetry on shutdown so nothing is dropped.

        Combines `mem_items` (already pulled by the worker) with everything
        still queued in `self._q`. When the durable disk queue is enabled every
        record is persisted (durable across the shutdown). When it's disabled we
        attempt exactly one export of the combined batch and, on failure, drop
        as before — but we DO attempt it (the previous code dropped silently).

        Bounded and non-hanging: it pulls only already-queued items and makes at
        most a single export attempt, so a downed exporter can't make stop()
        block (`_export` itself has bounded timeouts).
        """
        remaining = mem_items + self._drain_remaining_queue()
        if not remaining:
            return
        if self._disk is not None:
            for rec in remaining:
                with swallow('telemetry_final_drain_persist_failed'):
                    self._persist_with_eviction(rec)
            return
        with swallow('telemetry_final_drain_export_failed'):
            self._export(remaining)

    def _drain_queue_on_stop(self) -> None:
        """stop()-side final drain of `self._q` (worker already exited)."""
        with swallow('telemetry_final_drain_failed'):
            self._final_drain([])

    def submit(self, record):
        if not self.enabled:
            return False
        redacted = self._redact(record)
        try:
            self._q.put_nowait(redacted)
            return True
        except queue.Full:
            # Backpressure path. With the durable queue enabled we
            # persist instead of dropping; otherwise we evict the
            # oldest in-memory record (legacy behavior).
            if self._disk is not None:
                self._persist_with_eviction(redacted)
                return True
            try:
                _ = self._q.get_nowait()
                self._q.put_nowait(redacted)
                if self.metrics is not None:
                    self.metrics.inc_telemetry_drop()
                return True
            except Exception:
                self._notify_error('telemetry_queue_full', {})
                if self.metrics is not None:
                    self.metrics.inc_telemetry_drop()
                return False

    def _peek_and_mark(self, budget: int) -> list[tuple[int, dict[str, Any]]]:
        """Peek up to `budget` head rows and mark them in-flight atomically.

        The peek and the `_inflight_ids` update happen under `_inflight_lock`
        so the eviction path (running on the producer/loop thread) can never
        observe a row that has been peeked but not yet marked checked-out — a
        gap that previously let an at-cap eviction ack-delete a just-peeked
        head row a subsequent failing export would then lose (Finding 3).
        """
        assert self._disk is not None
        with self._inflight_lock:
            rows = self._disk.peek(budget)
            self._inflight_ids |= {rid for rid, _ in rows}
        return rows

    def _clear_inflight(self) -> None:
        with self._inflight_lock:
            self._inflight_ids = set()

    def _persist_with_eviction(self, record: dict[str, Any]) -> None:
        assert self._disk is not None
        self._disk.enqueue(record)
        self._disk_approx_count += 1
        # Evict from the front when over the cap, using the in-memory
        # approximate count so the common (under-cap) submit path is O(1)
        # instead of a full COUNT(*) per record. When we believe we're
        # over the cap we reconcile against the real count before deleting
        # so the eviction stays correct even if the approximation drifted.
        if self._disk_approx_count > self.disk_queue_max:
            real = self._disk.count()
            self._disk_approx_count = real
            overflow = real - self.disk_queue_max
            if overflow > 0:
                # Peek enough head rows to cover the overflow PLUS any rows
                # currently checked out for retry, then evict only the rows
                # that are NOT in-flight. This prevents dropping records the
                # worker is mid-retry on (Finding 4) — those at the head would
                # otherwise be the first evicted.
                #
                # The ENTIRE critical section (snapshot inflight -> peek head
                # rows -> compute evictable -> ack) is held under
                # `_inflight_lock`, mirroring `_peek_and_mark` (Finding 1).
                # Snapshotting inflight under the lock and then releasing it
                # before the peek+ack left a gap: the worker could
                # `_peek_and_mark` rows [1,2,3] (marking them in-flight) after
                # eviction's stale empty snapshot, then eviction would still
                # ack-delete those rows while the worker exported them — losing
                # them on a failed export. Holding the lock across peek+ack
                # means the worker's atomic peek-and-mark cannot interleave
                # between our snapshot and our ack. The disk ops (peek/ack)
                # take only the DurableQueue's internal RLock and never call
                # back into `_inflight_lock`, so there is no lock-ordering
                # deadlock; keep the section as short as correctness allows.
                with self._inflight_lock:
                    inflight = set(self._inflight_ids)
                    want = min(256, overflow + len(inflight))
                    head = self._disk.peek(want)
                    evictable = [
                        rid for rid, _ in head if rid not in inflight
                    ][:overflow]
                    if evictable:
                        acked = self._disk.ack(evictable)
                        self._disk_approx_count = max(
                            0, self._disk_approx_count - acked
                        )
                if evictable and self.metrics is not None:
                    for _ in range(len(evictable)):
                        self.metrics.inc_telemetry_drop()

    def _requeue_mem_items(self, items: list[dict[str, Any]]) -> None:
        """Re-enqueue in-flight records after an export failure.

        Used only when the durable disk queue is disabled. The in-memory
        queue is bounded (`maxsize`); if it's full we evict the oldest
        record to make room — bounded memory growth, but no silent loss of
        the just-failed batch on a transient backend outage.
        """
        for rec in items:
            try:
                self._q.put_nowait(rec)
            except queue.Full:
                try:
                    _ = self._q.get_nowait()
                    self._q.put_nowait(rec)
                    if self.metrics is not None:
                        self.metrics.inc_telemetry_drop()
                except Exception:
                    if self.metrics is not None:
                        self.metrics.inc_telemetry_drop()

    def _redact(self, rec):
        """Return a redacted DEEP COPY of `rec`, leaving the caller's object
        (and any nested dicts/lists it shares) untouched.

        Recursion is required because PII nested under `features` / `raw` /
        `explain` would otherwise leak through the `backend` and disk-queue
        paths. But `_redact_in_place` mutates nested containers, and in
        `run_once` the same `features`/`explain` objects are reused across
        drift.observe, the drift_alert submit, run_detectors, and
        log.log_event in the same tick. Mutating them in place would let the
        first submit permanently rewrite a nested redact-target key for all
        downstream consumers (Finding 2). We deep-copy first so redaction is
        confined to the submitted/queued copy. Bounded depth in practice (the
        Solen event schema is two levels deep).
        """
        if not self.redact_keys:
            return copy.deepcopy(rec)
        out = copy.deepcopy(rec)
        self._redact_in_place(out)
        return out

    def _redact_in_place(self, obj):
        if isinstance(obj, dict):
            for k in list(obj.keys()):
                if k in self.redact_keys:
                    obj[k] = '[REDACTED]'
                else:
                    self._redact_in_place(obj[k])
        elif isinstance(obj, list):
            for i, v in enumerate(obj):
                self._redact_in_place(v)
                obj[i] = v

    # -----------------------------------------------------------------
    # Worker
    # -----------------------------------------------------------------

    def _run(self):
        # Track in-memory and disk-loaded records separately so that on
        # export failure we can re-persist *only* the in-memory side
        # (disk records are still on disk — re-persisting them would
        # duplicate). Likewise, when the circuit is blocked we drop the
        # disk records back without acking so the next iteration's
        # `peek()` doesn't return them again *and* we still own them.
        mem_items: list[dict[str, Any]] = []
        disk_items: list[tuple[int, dict[str, Any]]] = []
        last_flush = time.time()
        while not self._stop.is_set():
            try:
                # Pull from the in-memory queue first.
                try:
                    item = self._q.get(timeout=0.5)
                    mem_items.append(item)
                except queue.Empty:
                    pass

                # Backfill from disk if configured. Stop pulling more
                # disk rows than the batch size budget. The peek and the
                # in-flight marking happen atomically (under the lock) so the
                # eviction path can't drop a peeked-but-unmarked head row
                # (Finding 3).
                if self._disk is not None and not disk_items:
                    budget = max(0, self.batch_size - len(mem_items))
                    if budget > 0:
                        disk_items.extend(self._peek_and_mark(budget))

                buf_size = len(mem_items) + len(disk_items)
                now = time.time()
                if buf_size and (
                    buf_size >= self.batch_size or (now - last_flush) >= self.flush_secs
                ):
                    if self._circuit_blocked(now):
                        # Cooldown: don't ack disk rows — leave them so the
                        # next cycle (after cooldown) re-peeks naturally. But
                        # the in-memory items we already pulled must NOT be
                        # held in RAM for the full ~30s cooldown — a crash
                        # would lose them despite the durability promise
                        # (Finding 3). When the disk queue is enabled, persist
                        # them now and clear; otherwise re-enqueue to the
                        # bounded in-memory queue.
                        if mem_items:
                            if self._disk is not None:
                                for rec in mem_items:
                                    self._persist_with_eviction(rec)
                            else:
                                self._requeue_mem_items(mem_items)
                            mem_items = []
                        disk_items = []
                        self._clear_inflight()
                        self._stop.wait(0.5)
                        continue

                    batch = mem_items + [rec for _rid, rec in disk_items]
                    ok = self._export(batch)
                    if ok:
                        if self._disk is not None and disk_items:
                            acked = self._disk.ack([rid for rid, _ in disk_items])
                            self._disk_approx_count = max(
                                0, self._disk_approx_count - acked
                            )
                        mem_items = []
                        disk_items = []
                        self._clear_inflight()
                        last_flush = now
                        self._reset_cb()
                    else:
                        self._note_failure(now)
                        # Failure path: NEVER drop the in-flight batch.
                        # With the durable queue enabled, persist memory
                        # items so a crash during the backoff sleep doesn't
                        # lose them (disk_items are already durable — don't
                        # re-persist them). With the durable queue DISABLED,
                        # re-enqueue memory items into the in-memory queue
                        # (bounded) so a backend outage doesn't silently
                        # drop the batch. Either way mem_items is only
                        # cleared after we've handed the records off.
                        if self._disk is not None:
                            for rec in mem_items:
                                self._persist_with_eviction(rec)
                        else:
                            self._requeue_mem_items(mem_items)
                        mem_items = []
                        disk_items = []
                        self._clear_inflight()
            except Exception as e:
                self._notify_error('telemetry_thread_error', {'error': str(e)})

        # Post-loop FINAL DRAIN: the loop exited because stop() set the event.
        # Flush the buffer we've already pulled plus anything left in `self._q`
        # so a clean shutdown doesn't abandon them. disk_items were peeked but
        # NOT acked, so they remain durable on disk and the next run re-peeks
        # them — we only need to handle the in-memory side here.
        with swallow('telemetry_final_drain_failed'):
            self._final_drain(mem_items)
        self._clear_inflight()

    def _circuit_blocked(self, now):
        # Simple circuit breaker: open after 5 consecutive failures, close after cooldown
        if self._cb_state['open']:
            if now - self._cb_state['opened_at'] >= 30.0:
                self._cb_state['open'] = False
                self._cb_state['fail_count'] = 0
            else:
                return True
        return False

    def _reset_cb(self):
        self._cb_state['fail_count'] = 0
        self._cb_state['open'] = False

    def _note_failure(self, now):
        self._cb_state['fail_count'] += 1
        if self._cb_state['fail_count'] >= 5:
            self._cb_state['open'] = True
            self._cb_state['opened_at'] = now
            self._notify_error('telemetry_circuit_open', {'fail_count': self._cb_state['fail_count']})
            if self.metrics is not None:
                self.metrics.inc_telemetry_circuit_open()
        # Jittered backoff. Use the stop event's wait() rather than
        # time.sleep so a stop() during the (up to ~10s) backoff interrupts
        # the worker immediately instead of blocking the join timeout
        # (Finding 6). Behaviour is otherwise identical: it sleeps for the
        # backoff unless we're asked to stop.
        base = min(10.0, 0.5 * (2 ** min(self._cb_state['fail_count'], 5)))
        self._stop.wait(base + random.uniform(0, 0.5))

    # -----------------------------------------------------------------
    # Exporters
    # -----------------------------------------------------------------

    def _export(self, batch):
        try:
            if self.exporter == 'file' or not self.exporter:
                return self._export_file(batch)
            if self.exporter == 'http':
                return self._export_http(batch)
            if self.exporter == 'syslog':
                return self._export_syslog(batch)
            if self.exporter == 'backend':
                return self._export_backend(batch)
            self._notify_error('telemetry_unknown_exporter', {'exporter': self.exporter})
            return False
        except Exception as e:
            self._notify_error('telemetry_export_error', {'error': str(e)})
            return False

    def _export_file(self, batch):
        # Use solen_home() (creates ~/.solen and chmods it 0o700) instead of
        # hand-rolling expanduser+makedirs, which on a fresh host would leave the
        # agent's home world-traversable when the file exporter writes first —
        # the watchdog then flags tamper_perms on the agent's own dir.
        path = os.path.join(solen_home(), 'telemetry.jsonl')
        with open(path, 'a') as f:
            for rec in batch:
                f.write(json.dumps(rec) + '\n')
        if os.name == 'posix':
            with swallow('telemetry_chmod_error'):
                os.chmod(path, 0o600)
        return True

    @staticmethod
    def _is_local_host(host):
        """Loopback hosts are exempt from the https requirement (a local
        collector/syslog sink isn't on the wire)."""
        if not host:
            return False
        h = host.lower()
        if h in ('localhost', '127.0.0.1', '::1'):
            return True
        return h.startswith('127.')

    def _export_http(self, batch):
        if not self.endpoint:
            return False
        parsed = urlparse(self.endpoint)
        # Require TLS for a non-loopback HTTP exporter so telemetry (which can
        # carry host/process detail) isn't shipped in cleartext to an
        # unvalidated endpoint. The API key is NEVER attached here — that
        # credential is only ever sent to the enrolled backend over TLS
        # (see _export_backend).
        if parsed.scheme != 'https' and not self._is_local_host(parsed.hostname):
            self._notify_error(
                'telemetry_http_insecure',
                {'endpoint': self.endpoint, 'scheme': parsed.scheme},
            )
            return False
        headers = {'Content-Type': 'application/json'}
        resp = requests.post(self.endpoint, data=json.dumps(batch), headers=headers, timeout=5)
        return 200 <= resp.status_code < 300

    def _export_syslog(self, batch):
        target = self.endpoint or 'udp://127.0.0.1:514'
        parsed = urlparse(target)
        host = parsed.hostname or '127.0.0.1'
        port = parsed.port or 514
        # Syslog over UDP/TCP carries no API key, but refuse to ship records to
        # a non-loopback host without TLS so detail doesn't go out in cleartext.
        if parsed.scheme not in ('tls', 'ssl') and not self._is_local_host(host):
            self._notify_error(
                'telemetry_syslog_insecure',
                {'endpoint': target, 'scheme': parsed.scheme},
            )
            return False
        sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        try:
            for rec in batch:
                msg = json.dumps(rec).encode('utf-8')
                sock.sendto(msg, (host, port))
        finally:
            sock.close()
        return True

    def _export_backend(self, batch):
        """Send the batch to `POST {SOLEN_BACKEND_URL}/v1/alerts/batch`.

        Pulls the saved enrollment identity from `~/.solen/state/agent_identity.json`.
        Each record is shaped into an `AlertIn` and given a stable
        idempotency key so server-side dedup works on retries.
        """
        ident = enroll_module.load_identity()
        if not ident:
            self._notify_error('telemetry_backend_no_identity', {})
            return False
        backend = os.environ.get('SOLEN_BACKEND_URL') or 'http://127.0.0.1:8000'
        parsed = urlparse(backend)
        # Never put the API key on the wire in cleartext: require https for a
        # non-loopback backend. A plaintext remote backend is refused outright
        # rather than leaking the credential to an unvalidated endpoint.
        if parsed.scheme != 'https' and not self._is_local_host(parsed.hostname):
            self._notify_error(
                'telemetry_backend_insecure',
                {'backend': backend, 'scheme': parsed.scheme},
            )
            return False
        url = backend.rstrip('/') + '/v1/alerts/batch'
        headers = {
            'Content-Type': 'application/json',
            'X-Agent-Id': ident['agent_id'],
            'X-API-Key': ident['api_key'],
        }
        alerts = []
        for rec in batch:
            kind = str(rec.get('event') or rec.get('kind') or 'inference')
            alerts.append({
                'idempotency_key': _idempotency_key(ident['agent_id'], rec),
                'ts': int(rec.get('ts') or time.time()),
                'kind': kind,
                'severity': str(rec.get('severity') or 'info'),
                'label': rec.get('label'),
                'proba': rec.get('proba'),
                'features': rec.get('features'),
                'explain': rec.get('explain'),
                'raw': rec,
            })
        body = {'alerts': alerts}
        resp = requests.post(url, json=body, headers=headers, timeout=5)
        return 200 <= resp.status_code < 300
