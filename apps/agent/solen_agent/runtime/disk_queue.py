"""Durable disk-backed FIFO queue.

Used by the agent's telemetry pipeline to survive crashes / restarts:
when the in-memory queue is full, we persist the record to a tiny
SQLite file under `~/.solen/state/queue.db` instead of dropping it.
On the next flush cycle the worker thread drains records back into the
in-memory queue and exports them.

Why SQLite and not a file-based JSONL? Three reasons:

* Atomic writes (no half-written records on power loss).
* Cheap single-row deletes after an ack — JSONL would force compaction.
* The dependency is already in the Python stdlib.

This module is intentionally thread-safe via a single re-entrant lock.
The agent runs one TelemetryClient and one policy poller in the same
process, so contention is low and the global lock is simpler than a
per-method lock.
"""

from __future__ import annotations

import json
import os
import sqlite3
import threading
import time
from typing import Any

from .paths import state_dir

DEFAULT_DB_BASENAME = 'queue.db'
SCHEMA = """
CREATE TABLE IF NOT EXISTS queued_alerts (
    id          INTEGER PRIMARY KEY AUTOINCREMENT,
    payload     TEXT NOT NULL,
    created_at  INTEGER NOT NULL
);
"""


class DurableQueue:
    """A small SQLite-backed FIFO. Records are JSON-encoded dicts."""

    def __init__(self, path: str | None = None) -> None:
        self.path = path or os.path.join(state_dir(), DEFAULT_DB_BASENAME)
        # Pre-create the file with 0600 BEFORE sqlite3.connect() opens it.
        # `sqlite3.connect()` would otherwise create it under the process
        # umask (typically 0644), leaving a brief window where the queue
        # is world-readable on shared hosts.
        if os.name == 'posix' and not os.path.isfile(self.path):
            fd = os.open(self.path, os.O_CREAT | os.O_RDWR | os.O_EXCL, 0o600)
            os.close(fd)
        self._lock = threading.RLock()
        # Defense-in-depth: once close() runs, all ops become safe no-ops so a
        # residual shutdown race (the worker touching the queue after stop()
        # closed it) can never raise sqlite3.ProgrammingError or corrupt state.
        # This is a GUARD, not the durability fix — the join-before-close
        # ordering in TelemetryClient.stop() is what actually prevents loss.
        self._closed = False
        self._conn = sqlite3.connect(
            self.path,
            isolation_level=None,  # autocommit; we manage our own BEGIN/COMMIT
            check_same_thread=False,
        )
        self._conn.execute('PRAGMA journal_mode=WAL')
        # FULL (not NORMAL) so a committed enqueue survives power loss. With
        # WAL+NORMAL the WAL is only fsynced at checkpoint, so an OS/power crash
        # between commit and checkpoint can lose acknowledged records — which
        # contradicts this queue's whole reason to exist (a DURABLE buffer).
        # FULL trades some throughput for that durability; correctness wins here.
        self._conn.execute('PRAGMA synchronous=FULL')
        self._conn.executescript(SCHEMA)
        # Defensive chmod: in case the file pre-existed under a different
        # mode (e.g. user copied it from a backup), tighten it. WAL mode also
        # spawns `-wal` / `-shm` sidecars NEXT TO the DB — sqlite creates them
        # under the process umask (typically world-readable), leaking queued
        # telemetry in cleartext on a shared host. Re-tighten all three on every
        # open; the sidecars may not exist yet (no write has happened), so the
        # chmod is best-effort.
        self._tighten_perms()

    def _tighten_perms(self) -> None:
        """chmod the DB and its WAL/SHM sidecars to 0o600 (POSIX, best-effort)."""
        if os.name != 'posix':
            return
        for suffix in ('', '-wal', '-shm'):
            target = self.path + suffix
            try:
                os.chmod(target, 0o600)
            except OSError:
                # Sidecar may not exist yet, or we may not own it — defensive.
                pass

    # -----------------------------------------------------------------
    # Mutations
    # -----------------------------------------------------------------

    def enqueue(self, record: dict[str, Any]) -> int:
        payload = json.dumps(record, default=str)
        with self._lock:
            if self._closed:
                return 0
            cur = self._conn.execute(
                'INSERT INTO queued_alerts(payload, created_at) VALUES (?, ?)',
                (payload, int(time.time())),
            )
            return int(cur.lastrowid)

    def ack(self, ids: list[int]) -> int:
        if not ids:
            return 0
        with self._lock:
            if self._closed:
                return 0
            placeholders = ','.join('?' for _ in ids)
            cur = self._conn.execute(
                f'DELETE FROM queued_alerts WHERE id IN ({placeholders})',
                ids,
            )
            return int(cur.rowcount or 0)

    def truncate(self) -> int:
        """Test helper — drop everything."""
        with self._lock:
            if self._closed:
                return 0
            cur = self._conn.execute('DELETE FROM queued_alerts')
            return int(cur.rowcount or 0)

    # -----------------------------------------------------------------
    # Reads
    # -----------------------------------------------------------------

    def peek(self, n: int = 50) -> list[tuple[int, dict[str, Any]]]:
        if n <= 0:
            return []
        with self._lock:
            if self._closed:
                return []
            cur = self._conn.execute(
                'SELECT id, payload FROM queued_alerts ORDER BY id ASC LIMIT ?',
                (max(1, int(n)),),
            )
            rows = cur.fetchall()
        out: list[tuple[int, dict[str, Any]]] = []
        for rid, payload in rows:
            try:
                out.append((int(rid), json.loads(payload)))
            except (ValueError, TypeError):
                # Corrupt row — drop it so the queue keeps draining.
                self.ack([int(rid)])
        return out

    def count(self) -> int:
        with self._lock:
            if self._closed:
                return 0
            cur = self._conn.execute('SELECT COUNT(*) FROM queued_alerts')
            row = cur.fetchone()
        return int(row[0]) if row else 0

    def close(self) -> None:
        with self._lock:
            # Set _closed under the lock BEFORE closing the connection so any
            # concurrent enqueue/peek/ack/count either ran fully before us (and
            # saw the live connection) or sees _closed and becomes a no-op —
            # never touching a half-closed connection.
            self._closed = True
            try:
                self._conn.close()
            except sqlite3.Error:
                pass
