"""The native event-source scaffolds (Windows ETW / macOS ESF) are honest
stubs: unavailable forever, drain zeros, never raise. And the only real
prevention hook (`NoopPreventionHook`) audits but never blocks.
"""

from __future__ import annotations

from unittest.mock import patch

import pytest

from apps.agent.solen_agent.collect.events_native import EsfEventSource, EtwEventSource
from apps.agent.solen_agent.runtime import log as log_mod
from apps.agent.solen_agent.runtime import prevention
from apps.agent.solen_agent.runtime.prevention import NoopPreventionHook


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

_ZERO = {
    'evt_exec_count': 0.0,
    'evt_short_lived_count': 0.0,
    'evt_new_outbound_count': 0.0,
}


def test_etw_scaffold_unavailable_and_zero():
    src = EtwEventSource()
    src.start()  # logs native_scaffold, never raises
    assert src.is_available() is False
    assert src.drain_window() == _ZERO
    src.stop()


def test_esf_scaffold_unavailable_and_zero():
    src = EsfEventSource()
    src.start()
    assert src.is_available() is False
    assert src.drain_window() == _ZERO
    src.stop()


def test_scaffold_start_logs_honest_reason():
    with patch.object(EtwEventSource, '_started', False, create=True):
        with patch('apps.agent.solen_agent.collect.events_native.log.log_event') as fake_log:
            EtwEventSource().start()
    assert fake_log.called
    record = fake_log.call_args[0][0]
    assert record['reason'] == 'native_scaffold'
    assert record['platform'] == 'windows'


def test_noop_prevention_block_exec_returns_false_and_logs():
    hook = NoopPreventionHook()
    with patch.object(prevention.log, 'log_event') as fake_log:
        result = hook.block_exec(1234)
    assert result is False
    assert fake_log.called
    record = fake_log.call_args[0][0]
    assert record['event'] == 'prevention_would_block'
    assert record['enforced'] is False
    assert record['action'] == 'block_exec'
    assert record['pid'] == 1234


def test_noop_prevention_block_connect_and_isolate_return_false():
    hook = NoopPreventionHook()
    assert hook.block_connect(7, ('1.2.3.4', 443)) is False
    assert hook.isolate_host() is False


def test_noop_prevention_never_raises_when_log_fails():
    hook = NoopPreventionHook()
    with patch.object(prevention.log, 'log_event', side_effect=RuntimeError('boom')):
        # Logging failure must not propagate; still returns False.
        assert hook.block_exec(1) is False
