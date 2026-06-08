"""Real synchronous exec prevention on Linux via fanotify permission events.

Unlike the rest of the response path (which acts *after* detection), this is
genuine block-*before*-execution. The Linux **fanotify** API can deliver a
``FAN_OPEN_EXEC_PERM`` permission event: when any process is about to
``execve()`` a binary, the kernel pauses it and asks userspace for a verdict —
``FAN_ALLOW`` or ``FAN_DENY``. A ``FAN_DENY`` makes the ``execve`` fail with
``EPERM`` before a single instruction of the target runs.

This is not an eBPF-LSM (which runs in-kernel) but it is real, kernel-mediated,
synchronous prevention reachable from a userspace agent. It requires
``CAP_SYS_ADMIN`` to set the mark; without it the guard reports unavailable and
the agent keeps running detection-only.

Design / safety (a prevention bug must never brick the host):

  * **Default fail-OPEN.** Any error — can't resolve the path, can't hash,
    decode failure, handler exception — results in ``FAN_ALLOW``. The guard
    only ever ``FAN_DENY``s an *explicit* blocklist match.
  * **Always respond.** Every permission event is answered (and its event fd
    closed); a missed response would hang the execing process. The reader loop
    is wrapped so it can never die on a bad frame and leave execs stuck.
  * **Opt-in.** Wiring (`run_loop`) gates the guard on
    ``SOLEN_PREVENTION_ENABLED`` (default off). Blocking execution is
    high-risk; operators turn it on deliberately, exactly like §5 auto-response.

The blocklist is two sets: executable **path prefixes** (e.g. ``/tmp/``,
``/dev/shm/``) and **sha256 hashes** — the latter sourced from the org's IOC
feed, so a known-bad hash distributed by the backend is refused execution
fleet-wide in real time.
"""

from __future__ import annotations

import ctypes
import ctypes.util
import hashlib
import os
import select
import struct
import threading
from typing import Any, Callable

from . import log

# --- fanotify constants (from <sys/fanotify.h> / <linux/fanotify.h>) --------
FAN_CLOEXEC = 0x00000001
FAN_NONBLOCK = 0x00000002
FAN_CLASS_CONTENT = 0x00000004  # required for permission events

FAN_OPEN_EXEC_PERM = 0x00040000

FAN_MARK_ADD = 0x00000001
FAN_MARK_MOUNT = 0x00000010

FAN_ALLOW = 0x01
FAN_DENY = 0x02

FAN_NOFD = -1
FANOTIFY_METADATA_VERSION = 3

# event_f_flags passed to fanotify_init (how the kernel opens the event fd).
_O_RDONLY = 0
_O_CLOEXEC = 0o2000000
_AT_FDCWD = -100

# struct fanotify_event_metadata: __u32 event_len; __u8 vers; __u8 reserved;
# __u16 metadata_len; __aligned_u64 mask; __s32 fd; __s32 pid;  (24 bytes)
_EVENT_META = struct.Struct('=IBBHQii')
_EVENT_META_LEN = _EVENT_META.size  # 24

# struct fanotify_response: __s32 fd; __u32 response;  (8 bytes)
_RESPONSE = struct.Struct('=iI')

# Per os.read() chunk. The old value (16 events) truncated exec-event bursts:
# a flood of execs filled the kernel queue faster than 16-at-a-time reads
# drained it, the queue overflowed, and the kernel auto-ALLOWED the dropped
# events. Enlarge substantially AND (in _run) loop os.read until EAGAIN so a
# single select-readable wakeup drains the whole pending queue.
_READ_BUF = 4096 * _EVENT_META_LEN
# Cap the hash cache so a host that execs many distinct binaries can't grow it
# without bound.
_HASH_CACHE_MAX = 4096
# Largest exec we'll hash on the single fanotify responder thread. Hashing a
# multi-hundred-MB binary inline would stall the responder and block ALL execs
# system-wide, so an oversized target is NOT hashed — it fails OPEN (allowed).
# Matches the IOC matcher's 256 MiB cap.
_MAX_HASH_BYTES = 256 * 1024 * 1024
_HASH_CHUNK = 1 << 16  # 64 KiB


def _load_fanotify() -> tuple[Callable[..., int], Callable[..., int]] | None:
    """Resolve glibc's fanotify_init / fanotify_mark wrappers via ctypes.

    Returns ``(fanotify_init, fanotify_mark)`` or ``None`` when libc or the
    symbols aren't available (very old glibc / non-glibc). Never raises.
    """
    try:
        libc_name = ctypes.util.find_library('c') or 'libc.so.6'
        libc = ctypes.CDLL(libc_name, use_errno=True)
        init = libc.fanotify_init
        init.restype = ctypes.c_int
        init.argtypes = [ctypes.c_uint, ctypes.c_uint]
        mark = libc.fanotify_mark
        mark.restype = ctypes.c_int
        mark.argtypes = [
            ctypes.c_int, ctypes.c_uint, ctypes.c_uint64,
            ctypes.c_int, ctypes.c_char_p,
        ]
    except (OSError, AttributeError):
        return None
    return init, mark


def parse_events(buf: bytes) -> list[dict[str, Any]]:
    """Parse a fanotify read buffer into a list of event dicts.

    Each event: ``{'event_len', 'vers', 'mask', 'fd', 'pid'}``. Pure and
    defensive — a malformed buffer yields the events parsed so far. This is
    the unit-tested decode surface; no syscalls here.
    """
    events: list[dict[str, Any]] = []
    off = 0
    n = len(buf)
    while off + _EVENT_META_LEN <= n:
        try:
            event_len, vers, _reserved, _meta_len, mask, fd, pid = (
                _EVENT_META.unpack_from(buf, off)
            )
        except struct.error:
            break
        if event_len < _EVENT_META_LEN:
            break
        events.append(
            {'event_len': event_len, 'vers': vers, 'mask': mask, 'fd': fd, 'pid': pid}
        )
        off += event_len
    return events


def decide_deny(
    path: str | None,
    blocked_paths: tuple[str, ...],
    blocked_hashes: frozenset[str],
    hash_fn: Callable[[str], str | None],
) -> tuple[bool, str | None]:
    """Decide whether an exec of `path` should be denied.

    Returns ``(deny, reason)``. Fail-open: an unknown / unresolvable path is
    allowed. Only an explicit path-prefix or sha256 match denies. Pure (the
    file hashing is injected so it's testable without touching disk).

    Path-prefix blocking needs a resolved `path`, but hash blocking does not:
    the injected `hash_fn` reads the event fd's inode, so a failed readlink
    (``path is None``) must NOT skip the hash check while a blocklist is
    active — otherwise a known-bad hash would fail OPEN merely because the
    path couldn't be resolved. We therefore still hash on a None path and only
    fall back to ALLOW when hashing itself fails.
    """
    # Normalize identically to set_blocklist (`replace('\\','/').lower()`) so
    # the prefix comparison is symmetric — a backslash in the resolved path
    # must not dodge a forward-slash-normalized blocked prefix.
    low = path.replace('\\', '/').lower() if path else None
    if low is not None:
        for prefix in blocked_paths:
            if prefix and low.startswith(prefix):
                return True, f'blocked_path:{prefix}'
    if blocked_hashes:
        try:
            digest = hash_fn(path or '')
        except Exception:
            digest = None
        if digest and digest.lower() in blocked_hashes:
            return True, f'blocked_sha256:{digest.lower()[:16]}'
    return False, None


class FanotifyExecGuard:
    """Continuous, kernel-mediated exec prevention over one or more mounts.

    Marks each configured mount for ``FAN_OPEN_EXEC_PERM`` and answers every
    pre-exec permission event with allow/deny based on the current blocklist.
    Lifecycle mirrors the other runtime singletons (`start`/`stop`/
    `is_available`). All enforcement runs on a daemon reader thread; the public
    surface never raises into the loop.
    """

    def __init__(
        self,
        marks: list[str],
        on_block: Callable[[dict[str, Any]], None] | None = None,
        deny_unhashable: bool = False,
    ) -> None:
        self._marks = [m for m in marks if m]
        self._on_block = on_block
        # When an enforce blocklist is active but a target is oversized /
        # unhashable, we can't prove it ISN'T blocklisted. Default fail-OPEN
        # (allow) to preserve the never-brick-the-host invariant, but always
        # emit a high-severity observable. `deny_unhashable=True` flips to
        # fail-CLOSED (DENY) for those execs — opt-in for high-assurance hosts.
        self._deny_unhashable = bool(deny_unhashable)
        self._fan = _load_fanotify()
        self._fd: int = -1
        self._thread: threading.Thread | None = None
        self._stop = threading.Event()
        self._available = False

        self._lock = threading.Lock()
        self._blocked_paths: tuple[str, ...] = ()
        self._blocked_hashes: frozenset[str] = frozenset()

        # (path, mtime_ns, size) -> sha256, so we don't re-hash a stable binary
        # on every exec.
        self._hash_cache: dict[tuple[str, int, int], str] = {}

        # Observability.
        self.allowed = 0
        self.denied = 0
        self.errors = 0
        self.overflows = 0
        # Execs allowed despite an active enforce blocklist because the target
        # was oversized/unreadable (the fail-open hash-enforcement gap).
        self.unhashable_allowed = 0

    # -- configuration -------------------------------------------------------
    def set_blocklist(self, paths: list[str], hashes: list[str] | set[str]) -> None:
        """Replace the blocklist atomically. Cheap; safe to call each tick."""
        norm_paths = tuple(p.replace('\\', '/').lower() for p in paths if p)
        norm_hashes = frozenset(h.lower() for h in hashes if h)
        with self._lock:
            self._blocked_paths = norm_paths
            self._blocked_hashes = norm_hashes

    # -- lifecycle -----------------------------------------------------------
    def start(self) -> None:
        if self._available or self._fan is None:
            if self._fan is None:
                log.log_event(
                    {'event': 'prevention_unavailable', 'reason': 'fanotify_unsupported'}
                )
            return
        init, mark = self._fan
        try:
            fd = init(
                FAN_CLOEXEC | FAN_CLASS_CONTENT | FAN_NONBLOCK,
                _O_RDONLY | _O_CLOEXEC,
            )
            if fd < 0:
                raise OSError(ctypes.get_errno(), 'fanotify_init failed')
        except OSError as e:
            # No CAP_SYS_ADMIN / kernel without fanotify perm events.
            log.log_event(
                {'event': 'prevention_unavailable', 'reason': 'fanotify_init', 'error': str(e)}
            )
            return

        marked = 0
        for m in self._marks:
            try:
                rc = mark(
                    fd, FAN_MARK_ADD | FAN_MARK_MOUNT, FAN_OPEN_EXEC_PERM,
                    _AT_FDCWD, m.encode('utf-8'),
                )
                if rc == 0:
                    marked += 1
                else:
                    log.log_event({
                        'event': 'prevention_mark_failed', 'mark': m,
                        'errno': ctypes.get_errno(),
                    })
            except OSError as e:
                log.log_event({'event': 'prevention_mark_failed', 'mark': m, 'error': str(e)})
        if marked == 0:
            try:
                os.close(fd)
            except OSError:
                pass
            log.log_event({'event': 'prevention_unavailable', 'reason': 'no_marks'})
            return

        self._fd = fd
        self._stop.clear()
        self._available = True
        self._thread = threading.Thread(
            target=self._run, name='solen-fanotify-guard', daemon=True
        )
        self._thread.start()
        log.log_event({'event': 'prevention_active', 'marks': marked})

    def stop(self) -> None:
        # Signal stop and JOIN the reader thread BEFORE closing the fd: closing
        # first races the reader (it select()/read()/write()s self._fd), and a
        # reused fd number could then be touched by the still-running thread.
        # The reader wakes within its 1s select timeout, sees _stop, and exits.
        self._stop.set()
        thread = self._thread
        if thread is not None and thread.is_alive():
            thread.join(timeout=3.0)
        with self._lock:
            fd = self._fd
            self._fd = -1
        if fd >= 0:
            try:
                os.close(fd)
            except OSError:
                pass
        self._available = False
        self._thread = None

    def is_available(self) -> bool:
        return self._available

    # -- decision helpers ----------------------------------------------------
    def _resolve_path(self, event_fd: int) -> str | None:
        """Resolve the on-disk path of the exec target from the event fd."""
        try:
            return os.readlink(f'/proc/self/fd/{event_fd}')
        except OSError:
            return None

    def _hash_fd(self, event_fd: int, *, force: bool = False) -> str | None:
        """sha256 the exact inode the kernel is about to exec, via the event fd.

        Hashing the event fd's backing inode (rather than re-opening the
        resolved path) closes a TOCTOU file-swap window: the bytes hashed are
        the inode being execed, not whatever the path points at by the time we
        re-open it.

        The cache is keyed by ``(path, mtime_ns, size)`` — fine for non-
        security uses (avoiding re-hashing a stable binary), but ``mtime`` is
        attacker-settable (``touch``/``utimensat``), so a same-size + same-
        mtime content swap would otherwise serve a stale (ALLOWED) digest and
        bypass an enforce-blocklisted hash. When `force` is set (the caller is
        evaluating an active blocklist) we therefore re-read the inode and
        never trust a cache hit for the allow/deny decision.

        Fail-OPEN by returning None on any error OR when the file exceeds
        `_MAX_HASH_BYTES`: hashing a huge binary inline would stall the single
        responder thread and block every exec on the host, so an oversized
        target is allowed rather than blocked. Never raises.
        """
        try:
            st = os.fstat(event_fd)
        except OSError:
            return None
        if st.st_size > _MAX_HASH_BYTES:
            # Too large to hash inline without stalling the responder — allow.
            return None
        link = f'/proc/self/fd/{event_fd}'
        # Cache by the resolved path (for readability) + identity (mtime, size).
        try:
            path = os.readlink(link)
        except OSError:
            path = link
        key = (path, st.st_mtime_ns, st.st_size)
        if not force:
            cached = self._hash_cache.get(key)
            if cached is not None:
                return cached
        try:
            h = hashlib.sha256()
            # Open the event fd's own /proc entry so we read the kernel's inode,
            # not a path an attacker may have swapped after the perm event.
            with open(link, 'rb') as f:
                for chunk in iter(lambda: f.read(_HASH_CHUNK), b''):
                    h.update(chunk)
            digest = h.hexdigest()
        except OSError:
            return None
        if len(self._hash_cache) >= _HASH_CACHE_MAX:
            self._hash_cache.clear()
        self._hash_cache[key] = digest
        return digest

    def _respond(self, event_fd: int, response: int) -> None:
        """Write the allow/deny verdict and close the event fd. Never raises."""
        try:
            os.write(self._fd, _RESPONSE.pack(event_fd, response))
        except OSError:
            self.errors += 1
        finally:
            try:
                os.close(event_fd)
            except OSError:
                pass

    def _handle(self, event: dict[str, Any]) -> None:
        event_fd = event.get('fd', FAN_NOFD)
        if not isinstance(event_fd, int) or event_fd < 0:
            # FAN_Q_OVERFLOW (fd == FAN_NOFD) or malformed — nothing to respond
            # to / close. The queue overflowed, so some exec perm events were
            # dropped and silently allowed by the kernel: count + log it so the
            # coverage gap is observable rather than invisible.
            self.overflows += 1
            try:
                log.log_event(
                    {'event': 'prevention_overflow', 'overflows': self.overflows}
                )
            except Exception:
                pass
            return
        # Fail-open by construction: default ALLOW, only flip to DENY on an
        # explicit blocklist match.
        response = FAN_ALLOW
        reason: str | None = None
        path: str | None = None
        unhashable = False
        hashes: frozenset[str] = frozenset()
        try:
            path = self._resolve_path(event_fd)
            with self._lock:
                paths = self._blocked_paths
                hashes = self._blocked_hashes

            # Track whether a hash was actually computed: when a hash blocklist
            # is active and the target is oversized/unreadable, _hash_fd returns
            # None and the file silently fails OPEN — an attacker can pad a
            # blocklisted binary past _MAX_HASH_BYTES to bypass hash enforcement.
            def _hash(_p: str | None) -> str | None:
                nonlocal unhashable
                digest = self._hash_fd(event_fd, force=True)
                if digest is None:
                    unhashable = True
                return digest

            # Hash via the event fd (not the re-opened path) so the bytes
            # hashed are the inode the kernel is about to exec (no TOCTOU).
            # `force=True` bypasses the (path, mtime, size) cache so an
            # attacker-set mtime can't serve a stale ALLOWED digest for a
            # security-critical blocklist evaluation.
            deny, reason = decide_deny(path, paths, hashes, _hash)
            if deny:
                response = FAN_DENY
            elif hashes and unhashable:
                # Active hash blocklist + a target we couldn't hash. We can't
                # prove it isn't blocklisted; surface it and, in fail-closed
                # mode, deny.
                reason = 'unhashable_under_enforce'
                if self._deny_unhashable:
                    response = FAN_DENY
        except Exception:
            self.errors += 1
            response = FAN_ALLOW  # never let a bug block execution
        self._respond(event_fd, response)
        if response == FAN_DENY:
            self.denied += 1
            self._emit_block(event.get('pid'), path, reason)
        elif hashes and unhashable:
            # Fail-open path for an unhashable exec under an active enforce
            # blocklist: allowed, but the coverage gap MUST be observable.
            self.allowed += 1
            self.unhashable_allowed += 1
            self._emit_unhashable(event.get('pid'), path)
        else:
            self.allowed += 1

    def _emit_block(self, pid: Any, path: str | None, reason: str | None) -> None:
        record = {
            'event': 'prevention_block',
            'enforced': True,
            'mechanism': 'fanotify_open_exec_perm',
            'mitre_technique': 'T1059',
            'mitre_tactic': 'Execution',
            'severity': 'critical',
            'pid': pid,
            'path': path,
            'reason': reason,
        }
        try:
            log.log_event(dict(record))
        except Exception:
            pass
        if self._on_block is not None:
            try:
                self._on_block(record)
            except Exception:
                pass

    def _emit_unhashable(self, pid: Any, path: str | None) -> None:
        """Observable for the fail-open hash-enforcement gap: an exec was
        allowed despite an active enforce blocklist because the target couldn't
        be hashed (oversized past `_MAX_HASH_BYTES` or unreadable). High
        severity — an attacker may have padded a blocklisted binary to slip it
        past the cap. Enable `deny_unhashable` to fail closed instead."""
        record = {
            'event': 'prevention_unhashable_allowed',
            'enforced': False,
            'mechanism': 'fanotify_open_exec_perm',
            'mitre_technique': 'T1059',
            'mitre_tactic': 'Execution',
            'severity': 'high',
            'pid': pid,
            'path': path,
            'reason': 'oversized_or_unreadable_under_enforce',
        }
        try:
            log.log_event(dict(record))
        except Exception:
            pass
        if self._on_block is not None:
            try:
                self._on_block(record)
            except Exception:
                pass

    # -- reader thread -------------------------------------------------------
    def _run(self) -> None:
        while not self._stop.is_set():
            try:
                ready, _, _ = select.select([self._fd], [], [], 1.0)
            except (OSError, ValueError):
                if self._stop.is_set():
                    break
                continue
            if not ready:
                continue
            # Drain the whole pending queue on each readable wakeup. A single
            # _READ_BUF read can't hold a large exec burst, so loop os.read
            # until EAGAIN/BlockingIOError — otherwise leftover events sit in
            # the kernel queue, it overflows, and the kernel auto-ALLOWs.
            while not self._stop.is_set():
                try:
                    buf = os.read(self._fd, _READ_BUF)
                except BlockingIOError:
                    break
                except OSError:
                    break
                if not buf:
                    break
                for event in parse_events(buf):
                    try:
                        self._handle(event)
                    except Exception:
                        # Must always respond; a handler that somehow raised
                        # still tries to allow+close so the execing process
                        # never hangs.
                        self.errors += 1
                        fd = event.get('fd')
                        if isinstance(fd, int) and fd >= 0:
                            self._respond(fd, FAN_ALLOW)
                # A short read means the queue is drained for now; go back to
                # select() rather than spin on EAGAIN.
                if len(buf) < _READ_BUF:
                    break


__all__ = ['FanotifyExecGuard', 'parse_events', 'decide_deny']
