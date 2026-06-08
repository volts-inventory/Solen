"""Tests for the between-tick event source (collect/events.py).

The SamplingEventSource is driven deterministically by monkeypatching
`events.psutil.process_iter` / `events.psutil.net_connections` and calling its
`_sample_once()` step directly, rather than relying on the real background
thread or wall-clock timing.
"""

from __future__ import annotations

from collections import namedtuple
from unittest.mock import patch

import psutil

from apps.agent.solen_agent.collect import events
from apps.agent.solen_agent.collect.events import (
    NullEventSource,
    SamplingEventSource,
    build_event_source,
)
from apps.agent.solen_agent.collect.events_linux import KernelProcEventSource

Proc = namedtuple('Proc', ['info'])
Conn = namedtuple('Conn', ['fd', 'family', 'type', 'laddr', 'raddr', 'status', 'pid'])
Addr = namedtuple('Addr', ['ip', 'port'])


def _procs(pids):
    return [Proc({'pid': p, 'create_time': float(p)}) for p in pids]


def _conn(rip, rport, status=psutil.CONN_ESTABLISHED):
    return Conn(0, 2, 1, Addr('10.0.0.5', 12345), Addr(rip, rport), status, 0)


def _drive(src, pid_snapshots, dest_snapshots=None):
    """Feed each snapshot in turn through one _sample_once() call."""
    dest_snapshots = dest_snapshots or [[] for _ in pid_snapshots]
    for pids, dests in zip(pid_snapshots, dest_snapshots):
        with (
            patch.object(events.psutil, 'process_iter', return_value=_procs(pids)),
            patch.object(events.psutil, 'net_connections', return_value=dests),
        ):
            src._sample_once()


def test_null_source_unavailable_and_zero():
    n = NullEventSource()
    assert n.is_available() is False
    summary = n.drain_window()
    assert summary == {
        'evt_exec_count': 0.0,
        'evt_short_lived_count': 0.0,
        'evt_new_outbound_count': 0.0,
    }
    # Lifecycle methods are no-ops and never raise.
    n.start()
    n.stop()


def test_exec_count_accumulates_distinct_new_pids():
    src = SamplingEventSource(sample_secs=1.0)
    # First snapshot is the baseline (no execs counted).
    # Then 2 new pids appear, then 1 more.
    _drive(src, [[1, 2, 3], [1, 2, 3, 4, 5], [1, 2, 3, 4, 5, 6]])
    summary = src.drain_window()
    assert summary['evt_exec_count'] == 3.0  # pids 4, 5, 6


def test_short_lived_process_detected():
    src = SamplingEventSource(sample_secs=1.0)
    # Baseline {1,2}. Then pid 99 appears (new exec). Then pid 99 is gone
    # (it appeared and disappeared within the window -> short-lived).
    _drive(src, [[1, 2], [1, 2, 99], [1, 2]])
    summary = src.drain_window()
    assert summary['evt_exec_count'] == 1.0  # pid 99
    assert summary['evt_short_lived_count'] == 1.0  # pid 99 vanished


def test_preexisting_process_exit_not_short_lived():
    src = SamplingEventSource(sample_secs=1.0)
    # pid 2 existed in the baseline and then exits — that is a normal
    # termination, NOT the short-lived-attack signal.
    _drive(src, [[1, 2, 3], [1, 3]])
    summary = src.drain_window()
    assert summary['evt_short_lived_count'] == 0.0


def test_new_outbound_destinations_counted():
    src = SamplingEventSource(sample_secs=1.0)
    snaps = [[1], [1], [1]]
    dests = [
        [],  # baseline: no outbound
        [_conn('8.8.8.8', 443), _conn('1.1.1.1', 53)],  # two new dests
        [_conn('8.8.8.8', 443), _conn('9.9.9.9', 443, psutil.CONN_SYN_SENT)],  # one more new
    ]
    _drive(src, snaps, dests)
    summary = src.drain_window()
    assert summary['evt_new_outbound_count'] == 3.0  # 8.8.8.8, 1.1.1.1, 9.9.9.9


def test_open_dests_not_recounted_after_drain():
    """A destination still open across a tick boundary must not be re-counted
    as 'new' in the next window. Regression: drain reset _seen_dests to empty,
    which made every open connection look new on the next sample."""
    src = SamplingEventSource(sample_secs=1.0)
    snaps = [[1], [1], [1]]
    dests = [
        [],                          # baseline
        [_conn('8.8.8.8', 443)],     # one new dest
        [_conn('8.8.8.8', 443)],     # same dest still open
    ]
    _drive(src, snaps[:2], dests[:2])
    first = src.drain_window()
    assert first['evt_new_outbound_count'] == 1.0
    # 8.8.8.8:443 is still open but was seen last window — not new.
    _drive(src, [[1]], [dests[2]])
    second = src.drain_window()
    assert second['evt_new_outbound_count'] == 0.0


def test_non_outbound_states_ignored():
    src = SamplingEventSource(sample_secs=1.0)
    dests = [
        [],
        [_conn('8.8.8.8', 443, psutil.CONN_LISTEN), _conn('1.1.1.1', 53, psutil.CONN_CLOSE)],
    ]
    _drive(src, [[1], [1]], dests)
    summary = src.drain_window()
    assert summary['evt_new_outbound_count'] == 0.0


def test_drain_returns_totals_then_resets():
    src = SamplingEventSource(sample_secs=1.0)
    _drive(src, [[1], [1, 2, 3]])
    first = src.drain_window()
    assert first['evt_exec_count'] == 2.0
    # Immediately draining again yields zeros (window reset).
    second = src.drain_window()
    assert second == {
        'evt_exec_count': 0.0,
        'evt_short_lived_count': 0.0,
        'evt_new_outbound_count': 0.0,
    }


def test_sample_survives_psutil_errors():
    src = SamplingEventSource(sample_secs=1.0)
    # Establish a baseline first.
    _drive(src, [[1, 2]])
    # A transient AccessDenied on either source must not raise or kill the
    # accumulator; the sample is simply skipped.
    with (
        patch.object(events.psutil, 'process_iter', side_effect=psutil.AccessDenied()),
        patch.object(events.psutil, 'net_connections', side_effect=OSError('boom')),
    ):
        src._sample_once()  # must not raise
    summary = src.drain_window()
    assert summary['evt_exec_count'] == 0.0


def test_build_event_source_disabled_returns_null():
    src = build_event_source({'events_enabled': False})
    assert isinstance(src, NullEventSource)
    assert src.is_available() is False


def test_build_event_source_none_cfg_returns_null():
    src = build_event_source(None)
    assert isinstance(src, NullEventSource)


def test_build_event_source_enabled_returns_sampling():
    with patch.object(events.log, 'log_event'):
        src = build_event_source({'events_enabled': True, 'events_sample_secs': 2})
    # With `events_source` defaulting to 'auto', a privileged host (one with
    # CAP_NET_ADMIN) gets the real KernelProcEventSource; an unprivileged host
    # degrades to the sampler. Either is valid; build never raises.
    assert isinstance(src, (SamplingEventSource, KernelProcEventSource, NullEventSource))
    if isinstance(src, SamplingEventSource):
        assert src.sample_secs == 2.0
    src.stop()


def test_build_event_source_never_raises_on_bad_cfg():
    # A non-numeric sample value must not raise out of the factory. Patch the
    # module logger so the factory's fallback path doesn't touch the real log
    # singleton (which would leave an open file handle for the test run).
    with patch.object(events.log, 'log_event'):
        # Force the sampler tier so the bad sample value exercises the
        # sampler's own coercion rather than being masked by the kernel source.
        src = build_event_source(
            {'events_enabled': True, 'events_sample_secs': 'nope', 'events_source': 'sampler'}
        )
    assert isinstance(src, (SamplingEventSource, NullEventSource))
    src.stop()


def test_start_stop_marks_availability():
    src = SamplingEventSource(sample_secs=1.0)
    assert src.is_available() is False
    with (
        patch.object(events.psutil, 'process_iter', return_value=_procs([1])),
        patch.object(events.psutil, 'net_connections', return_value=[]),
    ):
        src.start()
        assert src.is_available() is True
        src.stop()
    assert src.is_available() is False
