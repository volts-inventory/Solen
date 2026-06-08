"""Real Linux kernel-event source via the netlink process connector.

`SamplingEventSource` (in `events.py`) *polls* the process table fast and
infers events from deltas. That catches most short-lived processes but is still
sampling: a process born and reaped entirely between two polls is invisible.

This module is the privileged upgrade behind the same `EventSource` interface:
genuine kernel-driven collection. The Linux **process connector**
(`NETLINK_CONNECTOR` / `CN_IDX_PROC`) is a kernel multicast that emits an event
for *every* fork/exec/exit as it happens — the same mechanism `forkstat` and
the classic `exec-notify` use. No exec is missed to a sampling race.

Subscribing requires `CAP_NET_ADMIN` (binding the netlink group). When the
agent lacks that capability (the common unprivileged / sandbox case), `start()`
marks the source unavailable and never raises — `build_event_source` then falls
back to `SamplingEventSource`.

The connector reports exec/fork/exit only — there are no connection events on
this channel — so `evt_new_outbound_count` is always 0.0 here; the sampler
remains responsible for outbound destinations.

The unit-tested surface is the pure decoder `decode_proc_event(bytes)` and the
`_apply_event(...)` accumulator step. Tests craft raw byte frames and feed
decoded events directly; no real netlink socket is ever opened in tests.
"""

from __future__ import annotations

import os
import socket
import struct
import threading
from typing import Any

from ..runtime import log
from .events import _MAX_TRACKED, EventSource, _zero_summary

# --- netlink / connector constants (from <linux/netlink.h>,
# <linux/connector.h>, <linux/cn_proc.h>) ----------------------------------
NETLINK_CONNECTOR = 11
CN_IDX_PROC = 0x1
CN_VAL_PROC = 0x1

# nlmsg_type for a normal connector payload message.
NLMSG_DONE = 0x3

# proc_cn_mcast_op
PROC_CN_MCAST_LISTEN = 0x1

# proc_event.what values (enum what in <linux/cn_proc.h>).
PROC_EVENT_NONE = 0x00000000
PROC_EVENT_FORK = 0x00000001
PROC_EVENT_EXEC = 0x00000002
PROC_EVENT_EXIT = 0x80000000

# struct nlmsghdr: __u32 len, __u16 type, __u16 flags, __u32 seq, __u32 pid
_NLMSGHDR = struct.Struct('=IHHII')
_NLMSGHDR_SIZE = _NLMSGHDR.size  # 16

# struct cn_msg: struct cb_id {__u32 idx; __u32 val;}; __u32 seq; __u32 ack;
# __u16 len; __u16 flags; followed by `len` bytes of payload.
_CN_MSG = struct.Struct('=IIIIHH')
_CN_MSG_SIZE = _CN_MSG.size  # 20

# struct proc_event header: __u32 what; __u32 cpu; __u64 timestamp_ns; then a
# union. We parse `what` first, then the relevant union arm.
_PROC_EVENT_HDR = struct.Struct('=IIQ')
_PROC_EVENT_HDR_SIZE = _PROC_EVENT_HDR.size  # 16

# Receive buffer; connector frames are tiny but we read generously.
_RECV_BUF = 1024


def _build_subscribe_message() -> bytes:
    """Build the PROC_CN_MCAST_LISTEN netlink message that subscribes us to
    the process connector multicast."""
    # Payload: enum proc_cn_mcast_op (one __u32).
    payload = struct.pack('=I', PROC_CN_MCAST_LISTEN)
    cn_msg = _CN_MSG.pack(
        CN_IDX_PROC,  # cb_id.idx
        CN_VAL_PROC,  # cb_id.val
        0,            # seq
        0,            # ack
        len(payload),  # len
        0,            # flags
    ) + payload
    total_len = _NLMSGHDR_SIZE + len(cn_msg)
    nlmsghdr = _NLMSGHDR.pack(
        total_len,   # nlmsg_len
        NLMSG_DONE,  # nlmsg_type
        0,           # nlmsg_flags
        0,           # nlmsg_seq
        os.getpid() & 0xFFFFFFFF,  # nlmsg_pid
    )
    return nlmsghdr + cn_msg


def decode_proc_event(data: bytes) -> dict[str, Any] | None:
    """Parse one netlink connector frame into a normalized event dict.

    Returns ``{'what': 'fork'|'exec'|'exit', 'pid': int, 'ppid': int | None}``
    for relevant process events, or ``None`` for frames that are too short,
    not a connector message, not from the proc connector, or carry a
    `what` we don't track.

    Pure and defensive: every malformed / unexpected frame yields ``None``
    rather than raising. This is the unit-tested core of the source.
    """
    try:
        if len(data) < _NLMSGHDR_SIZE + _CN_MSG_SIZE + _PROC_EVENT_HDR_SIZE:
            return None

        # nlmsghdr
        nlmsg_len, nlmsg_type, _flags, _seq, _pid = _NLMSGHDR.unpack_from(data, 0)
        # Connector payloads ride as NLMSG_DONE; ignore control messages
        # (NLMSG_NOOP/ERROR/OVERRUN are < NLMSG_DONE).
        if nlmsg_type != NLMSG_DONE:
            return None

        # cn_msg
        idx, val, _cseq, _ack, _clen, _cflags = _CN_MSG.unpack_from(data, _NLMSGHDR_SIZE)
        if idx != CN_IDX_PROC or val != CN_VAL_PROC:
            return None

        proc_off = _NLMSGHDR_SIZE + _CN_MSG_SIZE
        what, _cpu, _ts = _PROC_EVENT_HDR.unpack_from(data, proc_off)
        union_off = proc_off + _PROC_EVENT_HDR_SIZE

        if what == PROC_EVENT_FORK:
            # struct fork_proc_event: parent_pid, parent_tgid, child_pid,
            # child_tgid (all __kernel_pid_t == __s32).
            if len(data) < union_off + 16:
                return None
            parent_pid, _ptgid, child_pid, _ctgid = struct.unpack_from(
                '=iiii', data, union_off
            )
            return {'what': 'fork', 'pid': int(child_pid), 'ppid': int(parent_pid)}

        if what == PROC_EVENT_EXEC:
            # struct exec_proc_event: process_pid, process_tgid (__s32 x2).
            if len(data) < union_off + 8:
                return None
            process_pid, _tgid = struct.unpack_from('=ii', data, union_off)
            return {'what': 'exec', 'pid': int(process_pid), 'ppid': None}

        if what == PROC_EVENT_EXIT:
            # struct exit_proc_event: process_pid, process_tgid, exit_code,
            # exit_signal (and newer kernels add parent fields). We only need
            # the pid.
            if len(data) < union_off + 8:
                return None
            process_pid, _tgid = struct.unpack_from('=ii', data, union_off)
            return {'what': 'exit', 'pid': int(process_pid), 'ppid': None}

        # PROC_EVENT_NONE (subscribe ack) and other events we don't track.
        return None
    except (struct.error, ValueError, IndexError):
        return None


class KernelProcEventSource(EventSource):
    """Kernel-driven event source over the Linux netlink process connector.

    A daemon reader thread receives fork/exec/exit frames as the kernel emits
    them and feeds them into the same window accumulator shape as
    `SamplingEventSource`:

      * fork / exec  -> count toward ``evt_exec_count`` (a process born this
        window);
      * a pid born this window that then exits this window ->
        ``evt_short_lived_count`` (the appeared-and-disappeared signal a single
        snapshot misses).

    ``evt_new_outbound_count`` is always 0.0: the process connector has no
    connection events. The sampler covers outbound destinations.

    `is_available()` is True only once the socket is bound and the subscribe
    message has been sent. Binding needs `CAP_NET_ADMIN`; without it `start()`
    sets the source unavailable and never raises so the factory can fall back.
    """

    def __init__(self) -> None:
        self._lock = threading.Lock()
        self._acc = _zero_summary()
        self._stop = threading.Event()
        self._thread: threading.Thread | None = None
        self._sock: socket.socket | None = None
        self._available = False

        # pids born during the current window (eligible to be short-lived).
        self._born_pids: set[int] = set()

    # -- lifecycle -----------------------------------------------------------
    def start(self) -> None:
        if self._available:
            return
        sock: socket.socket | None = None
        try:
            sock = socket.socket(
                socket.AF_NETLINK, socket.SOCK_DGRAM, NETLINK_CONNECTOR
            )
            # Bind to the process-connector multicast group. This is the step
            # that requires CAP_NET_ADMIN.
            sock.bind((os.getpid() & 0xFFFFFFFF, CN_IDX_PROC))
            sock.send(_build_subscribe_message())
            sock.setblocking(False)
        except (PermissionError, OSError) as e:
            # No CAP_NET_ADMIN / kernel without the connector / sandbox. Do not
            # raise — the factory falls back to the sampler.
            if sock is not None:
                try:
                    sock.close()
                except OSError:
                    pass
            log.log_event(
                {
                    'event': 'event_source_unavailable',
                    'reason': 'kernel_bind_failed',
                    'error': str(e),
                }
            )
            self._available = False
            return

        self._sock = sock
        self._stop.clear()
        self._available = True
        self._thread = threading.Thread(
            target=self._run, name='solen-kernel-proc-events', daemon=True
        )
        self._thread.start()

    def stop(self) -> None:
        self._stop.set()
        thread = self._thread
        sock = self._sock
        if sock is not None:
            try:
                sock.close()
            except OSError:
                pass
        if thread is not None and thread.is_alive():
            thread.join(timeout=2.0)
        self._sock = None
        self._available = False

    def is_available(self) -> bool:
        return self._available

    # -- accumulation --------------------------------------------------------
    def drain_window(self) -> dict[str, float]:
        try:
            with self._lock:
                summary = self._acc
                self._acc = _zero_summary()
                # Pids born last window are no longer eligible to be flagged
                # short-lived in the next: reset the born set each drain.
                self._born_pids = set()
            return summary
        except Exception:
            return _zero_summary()

    def _add(self, key: str, amount: float) -> None:
        self._acc[key] = self._acc.get(key, 0.0) + amount

    def _apply_event(self, evt: dict[str, Any] | None) -> None:
        """Fold one decoded event into the accumulator. Exposed for tests."""
        if not evt:
            return
        what = evt.get('what')
        pid = evt.get('pid')
        if not isinstance(pid, int):
            return
        with self._lock:
            if what in ('exec', 'fork'):
                self._add('evt_exec_count', 1.0)
                self._born_pids.add(pid)
                if len(self._born_pids) > _MAX_TRACKED:
                    self._born_pids.clear()
            elif what == 'exit':
                if pid in self._born_pids:
                    # Appeared and exited within this window -> short-lived.
                    self._add('evt_short_lived_count', 1.0)
                    self._born_pids.discard(pid)

    # -- thread body ---------------------------------------------------------
    def _run(self) -> None:
        sock = self._sock
        if sock is None:
            return
        while not self._stop.is_set():
            try:
                # Short timeout so stop() is responsive without busy-looping.
                sock.settimeout(1.0)
                data = sock.recv(_RECV_BUF)
            except (BlockingIOError, TimeoutError, socket.timeout):
                continue
            except OSError:
                # Socket closed under us (stop) or transient error.
                if self._stop.is_set():
                    break
                continue
            try:
                self._apply_event(decode_proc_event(data))
            except Exception:
                # The reader thread must never die on a bad frame.
                continue
