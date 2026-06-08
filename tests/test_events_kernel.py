"""Tests for the real Linux kernel-event source (collect/events_linux.py).

The unit-tested surface is the pure `decode_proc_event` decoder and the
`_apply_event` accumulator step — tests craft raw netlink-connector byte frames
and feed decoded events directly. No real netlink socket is ever opened, and the
`build_event_source` fallback is exercised by marking a fake kernel source
unavailable.
"""

from __future__ import annotations

import struct
from unittest.mock import patch

import pytest

from apps.agent.solen_agent.collect import events, events_linux
from apps.agent.solen_agent.collect.events import SamplingEventSource
from apps.agent.solen_agent.collect.events_linux import (
    CN_IDX_PROC,
    CN_VAL_PROC,
    NLMSG_DONE,
    PROC_EVENT_EXEC,
    PROC_EVENT_EXIT,
    PROC_EVENT_FORK,
    KernelProcEventSource,
    decode_proc_event,
)
from apps.agent.solen_agent.runtime import log as log_mod


@pytest.fixture(autouse=True)
def _reset_logger():
    """Close + reset the global logger after each test so a real-HOME log
    handle isn't orphaned into a later test's ResourceWarning."""
    yield
    if log_mod._logger is not None:
        for h in list(log_mod._logger.handlers):
            try:
                h.close()
            except Exception:
                pass
            log_mod._logger.removeHandler(h)
        log_mod._logger = None


def _frame(what: int, union: bytes, *, nlmsg_type=NLMSG_DONE, idx=CN_IDX_PROC, val=CN_VAL_PROC):
    """Craft a netlink-connector frame: nlmsghdr + cn_msg + proc_event."""
    proc_hdr = events_linux._PROC_EVENT_HDR.pack(what, 0, 0)
    payload = proc_hdr + union
    cn_msg = events_linux._CN_MSG.pack(idx, val, 0, 0, len(payload), 0) + payload
    total = events_linux._NLMSGHDR_SIZE + len(cn_msg)
    nlmsghdr = events_linux._NLMSGHDR.pack(total, nlmsg_type, 0, 0, 0)
    return nlmsghdr + cn_msg


def _fork(parent_pid, child_pid):
    return _frame(PROC_EVENT_FORK, struct.pack('=iiii', parent_pid, parent_pid, child_pid, child_pid))


def _exec(pid):
    return _frame(PROC_EVENT_EXEC, struct.pack('=ii', pid, pid))


def _exit(pid):
    return _frame(PROC_EVENT_EXIT, struct.pack('=ii', pid, pid))


# -- decoder ----------------------------------------------------------------
def test_decode_exec():
    evt = decode_proc_event(_exec(4242))
    assert evt == {'what': 'exec', 'pid': 4242, 'ppid': None}


def test_decode_fork():
    evt = decode_proc_event(_fork(100, 200))
    assert evt == {'what': 'fork', 'pid': 200, 'ppid': 100}


def test_decode_exit():
    evt = decode_proc_event(_exit(777))
    assert evt == {'what': 'exit', 'pid': 777, 'ppid': None}


def test_decode_garbage_returns_none():
    assert decode_proc_event(b'') is None
    assert decode_proc_event(b'\x00\x01\x02') is None
    assert decode_proc_event(b'\xff' * 8) is None


def test_decode_wrong_connector_idx_returns_none():
    # A frame from a different connector group is ignored.
    assert decode_proc_event(_exec(5)[:0] + _frame(PROC_EVENT_EXEC, struct.pack('=ii', 5, 5), idx=0x99)) is None


def test_decode_wrong_nlmsg_type_returns_none():
    assert decode_proc_event(_frame(PROC_EVENT_EXEC, struct.pack('=ii', 5, 5), nlmsg_type=0x2)) is None


def test_decode_untracked_what_returns_none():
    # PROC_EVENT_NONE (subscribe ack) and unknown `what` values yield None.
    assert decode_proc_event(_frame(0x0, b'\x00' * 16)) is None


# -- accumulator ------------------------------------------------------------
def test_apply_exec_counts_and_drain_resets():
    src = KernelProcEventSource()
    src._apply_event(decode_proc_event(_exec(10)))
    src._apply_event(decode_proc_event(_fork(1, 11)))
    summary = src.drain_window()
    assert summary['evt_exec_count'] == 2.0
    assert summary['evt_short_lived_count'] == 0.0
    assert summary['evt_new_outbound_count'] == 0.0
    # Drain reset the accumulator.
    assert src.drain_window() == {
        'evt_exec_count': 0.0,
        'evt_short_lived_count': 0.0,
        'evt_new_outbound_count': 0.0,
    }


def test_born_then_exit_is_short_lived():
    src = KernelProcEventSource()
    src._apply_event(decode_proc_event(_exec(55)))
    src._apply_event(decode_proc_event(_exit(55)))
    summary = src.drain_window()
    assert summary['evt_exec_count'] == 1.0
    assert summary['evt_short_lived_count'] == 1.0


def test_exit_of_unborn_pid_is_not_short_lived():
    src = KernelProcEventSource()
    # A pid that exits but was never born this window (pre-existing process).
    src._apply_event(decode_proc_event(_exit(9999)))
    summary = src.drain_window()
    assert summary['evt_short_lived_count'] == 0.0


def test_born_pids_reset_each_window():
    src = KernelProcEventSource()
    src._apply_event(decode_proc_event(_exec(7)))
    src.drain_window()
    # Exit arrives in the *next* window — no longer eligible to be short-lived.
    src._apply_event(decode_proc_event(_exit(7)))
    assert src.drain_window()['evt_short_lived_count'] == 0.0


def test_apply_none_and_bad_pid_are_noops():
    src = KernelProcEventSource()
    src._apply_event(None)
    src._apply_event({'what': 'exec', 'pid': 'notanint', 'ppid': None})
    assert src.drain_window()['evt_exec_count'] == 0.0


# -- factory fallback -------------------------------------------------------
def test_build_event_source_kernel_unavailable_falls_back_to_sampler():
    def _fake_start(self):
        # Simulate a bind failure: never becomes available.
        self._available = False

    with patch.object(KernelProcEventSource, 'start', _fake_start):
        src = build_or_default({'events_enabled': True, 'events_source': 'kernel'})
    assert isinstance(src, SamplingEventSource)


def test_build_event_source_auto_falls_back_to_sampler():
    def _fake_start(self):
        self._available = False

    with patch.object(KernelProcEventSource, 'start', _fake_start):
        src = build_or_default({'events_enabled': True, 'events_source': 'auto'})
    assert isinstance(src, SamplingEventSource)


def test_build_event_source_sampler_forces_sampler():
    # Even with a working kernel source, 'sampler' must force the sampler.
    called = {'kernel': False}

    def _fake_start(self):
        called['kernel'] = True
        self._available = True

    with patch.object(KernelProcEventSource, 'start', _fake_start):
        src = build_or_default({'events_enabled': True, 'events_source': 'sampler'})
    assert isinstance(src, SamplingEventSource)
    assert called['kernel'] is False


def build_or_default(cfg):
    """Call build_event_source pinned to Linux so the kernel tier is reached."""
    with patch.object(events.platform, 'system', return_value='Linux'):
        return events.build_event_source(cfg)
