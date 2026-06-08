"""Tests for the userspace tamper-detection watchdog.

`check_once()` is driven deterministically against a temp model file we mutate;
the first pass establishes the baseline, a later mutation flags
`tamper_model_changed`, and a clean pass yields no signals. Never raises.
"""

from __future__ import annotations

import hashlib
from unittest.mock import patch

import pytest

from apps.agent.solen_agent.runtime import log as log_mod
from apps.agent.solen_agent.runtime import updater as updater_mod
from apps.agent.solen_agent.runtime.watchdog import AgentWatchdog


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


def _write(path, content):
    with open(path, 'w') as f:
        f.write(content)


def test_first_pass_establishes_baseline_no_signal(tmp_path):
    model = tmp_path / 'model.json'
    _write(str(model), '{"v": 1}')
    wd = AgentWatchdog(model_path=str(model))
    assert wd.check_once() == []  # baseline only
    # Second pass with no change is clean.
    assert wd.check_once() == []


def test_model_hash_change_flags_tamper(tmp_path):
    model = tmp_path / 'model.json'
    _write(str(model), '{"v": 1}')
    wd = AgentWatchdog(model_path=str(model))
    wd.check_once()  # baseline
    _write(str(model), '{"v": 2, "tampered": true}')
    signals = wd.check_once()
    assert 'tamper_model_changed' in signals
    # Re-baselined: the next clean pass does not re-flag.
    assert 'tamper_model_changed' not in wd.check_once()


def test_on_signal_sink_called(tmp_path):
    model = tmp_path / 'model.json'
    _write(str(model), 'a')
    received = []
    wd = AgentWatchdog(model_path=str(model), on_signal=received.append)
    wd.check_once()
    _write(str(model), 'b')
    wd.check_once()
    assert any(r['event'] == 'tamper_model_changed' for r in received)


def test_missing_model_does_not_raise(tmp_path):
    wd = AgentWatchdog(model_path=str(tmp_path / 'nope.json'))
    # Baseline hash is None; subsequent passes stay clean and never raise.
    assert wd.check_once() == []
    assert wd.check_once() == []


def test_check_once_never_raises_on_internal_error(tmp_path):
    model = tmp_path / 'model.json'
    _write(str(model), 'x')
    wd = AgentWatchdog(model_path=str(model))
    wd.check_once()
    with patch(
        'apps.agent.solen_agent.runtime.watchdog._sha256_file',
        side_effect=RuntimeError('boom'),
    ):
        # Internal error is swallowed; returns a list, does not raise.
        assert isinstance(wd.check_once(), list)


def test_perms_signal_flagged_for_loose_dir(tmp_path):
    model = tmp_path / 'model.json'
    _write(str(model), 'x')
    wd = AgentWatchdog(model_path=str(model))
    wd.check_once()  # baseline

    loose = str(tmp_path)

    with (
        patch('apps.agent.solen_agent.runtime.watchdog.solen_home', return_value=loose),
        patch('apps.agent.solen_agent.runtime.watchdog.state_dir', return_value=loose),
        patch('apps.agent.solen_agent.runtime.watchdog.os.name', 'posix'),
        patch(
            'apps.agent.solen_agent.runtime.watchdog.os.stat',
        ) as fake_stat,
    ):
        fake_stat.return_value.st_mode = 0o755  # group/other readable
        signals = wd.check_once()
    assert 'tamper_perms' in signals


def test_perms_signal_debounced_until_cleared(tmp_path):
    """Finding 8: tamper_perms latches — it emits once for a persistently
    loose dir, then stays quiet until perms are fixed (and re-arms)."""
    model = tmp_path / 'model.json'
    _write(str(model), 'x')
    received = []
    wd = AgentWatchdog(model_path=str(model), on_signal=received.append)
    wd.check_once()  # baseline

    loose = str(tmp_path)

    def _pass_with_mode(mode):
        with (
            patch('apps.agent.solen_agent.runtime.watchdog.solen_home', return_value=loose),
            patch('apps.agent.solen_agent.runtime.watchdog.state_dir', return_value=loose),
            patch('apps.agent.solen_agent.runtime.watchdog.os.name', 'posix'),
            patch('apps.agent.solen_agent.runtime.watchdog.os.stat') as fake_stat,
        ):
            fake_stat.return_value.st_mode = mode
            return wd.check_once()

    # First loose pass emits.
    assert 'tamper_perms' in _pass_with_mode(0o755)
    # Subsequent loose passes are debounced (no flood).
    assert 'tamper_perms' not in _pass_with_mode(0o755)
    assert 'tamper_perms' not in _pass_with_mode(0o755)
    # Only one emission so far.
    perm_events = [r for r in received if r['event'] == 'tamper_perms']
    assert len(perm_events) == 1

    # Perms fixed (owner-only) clears the latch...
    assert 'tamper_perms' not in _pass_with_mode(0o700)
    # ...so a later regression alerts again.
    assert 'tamper_perms' in _pass_with_mode(0o755)


def test_operator_update_does_not_flag_tamper(tmp_path):
    """Finding 7: a legitimate operator-initiated model update — where the
    updater recorded the new hash in the last-update marker — must NOT emit
    tamper_model_changed; the watchdog silently re-baselines instead."""
    model = tmp_path / 'model.json'
    _write(str(model), '{"v": 1}')
    marker = tmp_path / 'model.last_update.sha256'

    received = []
    wd = AgentWatchdog(model_path=str(model), on_signal=received.append)

    with patch.object(updater_mod, 'last_update_hash_path', return_value=str(marker)):
        wd.check_once()  # baseline on v1

        # Operator rolls out v2; the updater records its sha256 in the marker.
        new_bytes = b'{"v": 2, "rollout": true}'
        _write(str(model), new_bytes.decode())
        marker.write_text(hashlib.sha256(new_bytes).hexdigest())

        signals = wd.check_once()

    assert 'tamper_model_changed' not in signals
    assert not [r for r in received if r['event'] == 'tamper_model_changed']

    # A subsequent UNRECORDED change (real tamper) still alerts.
    with patch.object(updater_mod, 'last_update_hash_path', return_value=str(marker)):
        _write(str(model), '{"v": 3, "tampered": true}')
        signals2 = wd.check_once()
    assert 'tamper_model_changed' in signals2


def test_model_hash_check_error_emits_diagnostic(tmp_path):
    """Finding 9: a persistently failing model-hash check surfaces a
    low-severity diagnostic instead of being silently swallowed."""
    model = tmp_path / 'model.json'
    _write(str(model), 'x')
    received = []
    wd = AgentWatchdog(model_path=str(model), on_signal=received.append)
    wd.check_once()  # baseline established

    with patch(
        'apps.agent.solen_agent.runtime.watchdog._sha256_file',
        side_effect=RuntimeError('io fault'),
    ):
        signals = wd.check_once()

    assert isinstance(signals, list)  # never raises
    diag = [r for r in received if r['event'] == 'tamper_check_error']
    assert diag and diag[0]['check'] == 'model_hash'
    assert 'io fault' in diag[0]['error']
