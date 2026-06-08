"""Event-driven collection: an `EventSource` abstraction plus a universal,
unprivileged sampler implementation.

Today the agent samples host state once per tick (`run_loop`, default 600s).
An attacker who lands, executes, and cleans up *between* ticks is never
observed by a single snapshot. Real EDR is event-driven. This module adds an
event source that runs *between* inference ticks, accumulates events, and
feeds an event-window feature summary into each tick.

`EventSource` is the abstraction a future privileged backend can implement:

  * `EbpfEventSource` (Linux, eBPF/auditd) — kernel exec/connect tracepoints
  * `EtwEventSource`  (Windows, ETW)       — kernel/userland providers
  * `EsfEventSource`  (macOS, EndpointSecurity)

Those are privileged, platform-specific, and cannot run or be tested in CI, so
they are *not* implemented here. They drop in behind `build_event_source`
exactly the way `SamplingEventSource` does.

`SamplingEventSource` is the concrete, unprivileged, universally-runnable
source. It runs a background thread that polls the process and connection
tables faster than the tick interval and derives events from the deltas. This
genuinely catches the short-lived-process gap a single per-tick snapshot
misses, needs no special privileges, and is fully testable. eBPF/auditd is the
privileged *upgrade path* behind the same interface — it sees every exec
(not just those that survive between two samples) and never misses a race.

`NullEventSource` is the universal fallback so the rest of the agent never has
to branch on `None`: it is always available to call, reports
`is_available() == False`, and drains an all-zero summary.

The window summary keys (all floats, always present):

    evt_exec_count          distinct new processes observed since last drain
    evt_short_lived_count   processes that appeared and disappeared within the
                            window (between two samples) — the key signal a
                            single snapshot misses
    evt_new_outbound_count  distinct new remote outbound destinations — remote
                            (ip, port) in ESTABLISHED/SYN_SENT not seen before
"""

from __future__ import annotations

import platform
import threading
from abc import ABC, abstractmethod
from typing import Any

import psutil

from ..runtime import log

# Connection states that count as an outbound destination of interest.
_OUTBOUND_STATES = frozenset({psutil.CONN_ESTABLISHED, psutil.CONN_SYN_SENT})

# Bound the tracked sets so a long-running agent on a busy host can't grow
# memory without limit. When a tracking set exceeds the cap we clear it; the
# worst case is re-counting a handful of already-seen pids/dests as "new",
# which is acceptable for a coarse window summary.
_MAX_TRACKED = 4096


def _zero_summary() -> dict[str, float]:
    return {
        'evt_exec_count': 0.0,
        'evt_short_lived_count': 0.0,
        'evt_new_outbound_count': 0.0,
    }


class EventSource(ABC):
    """Abstract event source feeding an event-window summary into each tick.

    Implementations accumulate events between inference ticks and expose them
    via `drain_window()`, which atomically returns the accumulated summary and
    resets the window.
    """

    @abstractmethod
    def start(self) -> None:
        """Begin collecting events. Idempotent; never raises into the caller."""

    @abstractmethod
    def stop(self) -> None:
        """Stop collecting events. Idempotent; never raises into the caller."""

    @abstractmethod
    def is_available(self) -> bool:
        """True when this source is actively collecting events."""

    @abstractmethod
    def drain_window(self) -> dict[str, float]:
        """Return the window summary accumulated since the last drain and reset.

        Must never raise into the inference loop.
        """


class NullEventSource(EventSource):
    """Universal fallback: never available, always drains an all-zero summary.

    Used whenever no real event source can start (events disabled,
    unsupported platform, permissions, or a construction/start error) so the
    rest of the agent can call `drain_window()` unconditionally.
    """

    def start(self) -> None:
        return None

    def stop(self) -> None:
        return None

    def is_available(self) -> bool:
        return False

    def drain_window(self) -> dict[str, float]:
        return _zero_summary()


class SamplingEventSource(EventSource):
    """Unprivileged event source: a background thread that polls the process
    and connection tables faster than the tick interval and derives events
    from the deltas.

    Catches short-lived processes that appear and disappear between two
    inference ticks — the gap a single per-tick snapshot misses — without any
    special privileges.
    """

    def __init__(self, sample_secs: float = 5.0) -> None:
        # The sampler must poll faster than the tick interval to catch
        # short-lived activity; callers pass a value < interval.
        self.sample_secs = max(0.5, float(sample_secs))
        self._lock = threading.Lock()
        self._acc = _zero_summary()
        self._stop = threading.Event()
        self._thread: threading.Thread | None = None
        self._started = False

        # Cross-sample state (only touched on the sampler thread / via
        # `_sample_once`, which the loop never calls concurrently with the
        # thread because the thread is the sole caller once started).
        self._prev_pids: set[int] = set()
        # pids ever seen across the current window, to count distinct execs.
        self._seen_pids: set[int] = set()
        # pids *born during the current window* (counted as new execs). Only
        # these can be "short-lived": a process that was part of the window's
        # starting baseline and later exits is a normal termination, not the
        # appeared-and-disappeared signal we care about.
        self._born_pids: set[int] = set()
        # Remote (ip, port) destinations ever seen across the current window.
        self._seen_dests: set[tuple[str, int]] = set()
        # Destinations open in the most recent sample — the baseline drain()
        # resets `_seen_dests` to, so connections still open across a tick
        # boundary are not re-counted as "new" next window (mirrors
        # `_prev_pids`).
        self._prev_dests: set[tuple[str, int]] = set()
        self._first_sample = True
        self._first_dest_sample = True

    # -- lifecycle -----------------------------------------------------------
    def start(self) -> None:
        if self._started:
            return
        self._started = True
        self._stop.clear()
        self._thread = threading.Thread(
            target=self._run, name='solen-event-sampler', daemon=True
        )
        self._thread.start()

    def stop(self) -> None:
        self._stop.set()
        thread = self._thread
        if thread is not None and thread.is_alive():
            thread.join(timeout=2.0)
        self._started = False

    def is_available(self) -> bool:
        return self._started

    # -- accumulation --------------------------------------------------------
    def drain_window(self) -> dict[str, float]:
        """Atomically read and reset the accumulator."""
        try:
            with self._lock:
                summary = self._acc
                self._acc = _zero_summary()
                # Reset the window's distinct-set tracking so the next window
                # counts fresh. `_prev_pids` is intentionally *not* reset: it
                # is the cross-sample baseline used to detect short-lived
                # processes and must persist across drains.
                self._seen_pids = set(self._prev_pids)
                self._born_pids = set()
                # Reset to the current open-destination baseline (not empty),
                # so destinations still open across the tick boundary aren't
                # re-counted as "new" on the next sample.
                self._seen_dests = set(self._prev_dests)
            return summary
        except Exception:
            # Draining must never raise into the inference loop.
            return _zero_summary()

    def _add(self, key: str, amount: float) -> None:
        self._acc[key] = self._acc.get(key, 0.0) + amount

    def _sample_once(self) -> None:
        """Take one snapshot, diff against the previous, accumulate counts.

        Exposed for deterministic testing: tests monkeypatch
        `psutil.process_iter` / `psutil.net_connections` and call this directly
        rather than relying on the real thread or wall-clock timing.

        Fully defensive: any per-sample error is swallowed so the sampler
        thread never dies on a transient psutil failure.
        """
        try:
            cur_pids = self._snapshot_pids()
        except Exception:
            cur_pids = None
        try:
            cur_dests = self._snapshot_dests()
        except Exception:
            cur_dests = None

        with self._lock:
            if cur_pids is not None:
                self._diff_pids(cur_pids)
            if cur_dests is not None:
                self._diff_dests(cur_dests)

    def _snapshot_pids(self) -> set[int]:
        pids: set[int] = set()
        for proc in psutil.process_iter(['pid', 'create_time']):
            try:
                pids.add(int(proc.info['pid']))
            except (KeyError, TypeError, ValueError, psutil.Error):
                continue
        return pids

    def _snapshot_dests(self) -> set[tuple[str, int]]:
        dests: set[tuple[str, int]] = set()
        for conn in psutil.net_connections(kind='inet'):
            try:
                if conn.status not in _OUTBOUND_STATES:
                    continue
                raddr = conn.raddr
                if not raddr:
                    continue
                ip = raddr[0]
                port = int(raddr[1])
                if ip:
                    dests.add((str(ip), port))
            except (AttributeError, IndexError, TypeError, ValueError, psutil.Error):
                continue
        return dests

    def _diff_pids(self, cur_pids: set[int]) -> None:
        if self._first_sample:
            # First observation establishes the baseline; we can't call
            # pre-existing processes "new".
            self._prev_pids = cur_pids
            self._seen_pids |= cur_pids
            self._first_sample = False
            self._cap(self._prev_pids)
            self._cap(self._seen_pids)
            return

        # New execs: pids present now that we've never seen this window. These
        # are the processes "born" during the window — the only ones eligible
        # to be flagged short-lived if they later disappear.
        new_pids = cur_pids - self._seen_pids
        if new_pids:
            self._add('evt_exec_count', float(len(new_pids)))
            self._seen_pids |= new_pids
            self._born_pids |= new_pids

        # Short-lived: pids that were present in the previous sample but are
        # gone now AND were themselves born during this window (appeared and
        # disappeared between samples). A pid that existed before the window
        # started and exits is a normal termination, not the
        # short-lived-attack signal, so it is excluded by intersecting with
        # `_born_pids`.
        disappeared = self._prev_pids - cur_pids
        short_lived = disappeared & self._born_pids
        if short_lived:
            self._add('evt_short_lived_count', float(len(short_lived)))
            # A pid that has been counted short-lived shouldn't be recounted if
            # the OS later recycles the number within the same window.
            self._born_pids -= short_lived

        self._prev_pids = cur_pids
        self._cap(self._prev_pids)
        self._cap(self._seen_pids)
        self._cap(self._born_pids)

    def _diff_dests(self, cur_dests: set[tuple[str, int]]) -> None:
        if self._first_dest_sample:
            # First observation establishes the baseline; destinations already
            # open at startup are not "new" (mirrors `_diff_pids`).
            self._seen_dests = set(cur_dests)
            self._prev_dests = cur_dests
            self._first_dest_sample = False
            self._cap(self._seen_dests)
            self._cap(self._prev_dests)
            return

        new_dests = cur_dests - self._seen_dests
        if new_dests:
            self._add('evt_new_outbound_count', float(len(new_dests)))
            self._seen_dests |= new_dests
        self._prev_dests = cur_dests
        self._cap(self._seen_dests)
        self._cap(self._prev_dests)

    @staticmethod
    def _cap(s: set[Any]) -> None:
        if len(s) > _MAX_TRACKED:
            s.clear()

    # -- thread body ---------------------------------------------------------
    def _run(self) -> None:
        while not self._stop.is_set():
            self._sample_once()
            self._stop.wait(self.sample_secs)


def _platform_supported() -> bool:
    # The sampler only relies on psutil, so every platform psutil supports is
    # fine. Kept as a hook so a privileged backend can gate on kernel/OS.
    return platform.system().lower() in ('linux', 'darwin', 'windows')


def _build_sampler(cfg: dict[str, Any]) -> EventSource:
    sample_secs = float(cfg.get('events_sample_secs', 5) or 5)
    return SamplingEventSource(sample_secs=sample_secs)


def _try_kernel_source(explicit: bool) -> EventSource | None:
    """Try to start the real Linux kernel-connector source.

    Returns a started, available `KernelProcEventSource` on success, or `None`
    when it can't bind (no `CAP_NET_ADMIN`, kernel without the connector). When
    the kernel tier was *explicitly* requested (`events_source == 'kernel'`),
    logs `event_source_unavailable`/`kernel_bind_failed` before the caller falls
    back. Never raises.
    """
    try:
        from .events_linux import KernelProcEventSource

        src = KernelProcEventSource()
        src.start()
        if src.is_available():
            return src
        # start() already logs kernel_bind_failed on its own bind failure; emit
        # an extra marker only when the operator explicitly demanded kernel.
        if explicit:
            log.log_event(
                {
                    'event': 'event_source_unavailable',
                    'reason': 'kernel_bind_failed',
                    'fallback': 'sampler',
                }
            )
        try:
            src.stop()
        except Exception:
            pass
        return None
    except Exception as e:
        log.log_event(
            {
                'event': 'event_source_unavailable',
                'reason': 'kernel_build_error',
                'error': str(e),
            }
        )
        return None


def build_event_source(cfg: dict[str, Any] | None) -> EventSource:
    """Return an event source for the given config.

    With events disabled (or no cfg) returns a `NullEventSource`. Otherwise,
    selected by `cfg['events_source']` (default ``'auto'``):

      * ``'sampler'`` — force the unprivileged `SamplingEventSource`.
      * ``'kernel'`` / ``'auto'`` on Linux — prefer the real
        `KernelProcEventSource` (netlink process connector); if it can't bind
        (no `CAP_NET_ADMIN`), fall back to `SamplingEventSource`.

    The Windows ETW / macOS ESF native sources are documented scaffolds that
    never collect; on those platforms `'auto'` references them only to record
    the capability and then degrades to the sampler.

    Any construction error logs `event_source_unavailable` and falls back to a
    safe source. Never raises.
    """
    cfg = cfg or {}
    try:
        if not cfg.get('events_enabled'):
            return NullEventSource()
        if not _platform_supported():
            log.log_event(
                {'event': 'event_source_unavailable', 'reason': 'platform_unsupported'}
            )
            return NullEventSource()

        source = str(cfg.get('events_source', 'auto') or 'auto').lower()
        system = platform.system().lower()

        if source == 'sampler':
            return _build_sampler(cfg)

        if system == 'linux' and source in ('auto', 'kernel'):
            kernel = _try_kernel_source(explicit=(source == 'kernel'))
            if kernel is not None:
                return kernel
            return _build_sampler(cfg)

        # Non-Linux 'auto'/'kernel': reference the native scaffold so the
        # capability gap is recorded, then degrade to the sampler. The scaffold
        # itself never becomes available.
        if source in ('auto', 'kernel') and system in ('windows', 'darwin'):
            try:
                from .events_native import EsfEventSource, EtwEventSource

                native = EtwEventSource() if system == 'windows' else EsfEventSource()
                native.start()  # logs native_scaffold, stays unavailable
            except Exception:
                pass

        return _build_sampler(cfg)
    except Exception as e:
        log.log_event(
            {'event': 'event_source_unavailable', 'reason': 'build_error', 'error': str(e)}
        )
        return NullEventSource()
