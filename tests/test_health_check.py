"""Tests for the agent's --health detailed probe.

The probe checks model load + writable state/log dirs + disk-queue depth
+ optional backend reachability. We don't actually run a backend here —
the network probe path is exercised via the monkeypatched requests call.
"""

from __future__ import annotations

import json
import os

import pytest

from apps.agent.solen_agent.runtime import loop as loop_mod


@pytest.fixture
def isolated_home(tmp_path, monkeypatch):
    monkeypatch.setenv('HOME', str(tmp_path))
    # Some helpers call os.path.expanduser directly; make sure both work.
    monkeypatch.setattr(os.path, 'expanduser', lambda p: p.replace('~', str(tmp_path)))
    # The log module caches a logger with an open file handle. Reset it so
    # each test rebuilds against the patched HOME, and close handlers on
    # teardown so the temp file isn't held open (which would trip the
    # pytest `error`-level ResourceWarning filter).
    from apps.agent.solen_agent.runtime import log as log_mod

    log_mod._logger = None
    yield tmp_path
    if log_mod._logger is not None:
        for h in list(log_mod._logger.handlers):
            h.close()
            log_mod._logger.removeHandler(h)
        log_mod._logger = None


def test_detailed_health_returns_per_check_dict(isolated_home):
    result = loop_mod.run_health_check(detailed=True)
    assert isinstance(result, dict)
    assert 'checks' in result
    for key in ('model', 'state_dir', 'log_dir', 'disk_queue', 'backend'):
        assert key in result['checks']


def test_detailed_health_disk_queue_zero_when_absent(isolated_home):
    result = loop_mod.run_health_check(detailed=True)
    queue = result['checks']['disk_queue']
    assert queue['ok'] is True
    assert queue['depth'] == 0
    assert queue['present'] is False


def test_detailed_health_disk_queue_counts_records(isolated_home):
    from apps.agent.solen_agent.runtime.disk_queue import DurableQueue

    state_dir = isolated_home / '.solen' / 'state'
    state_dir.mkdir(parents=True, exist_ok=True)
    q = DurableQueue(str(state_dir / 'queue.db'))
    q.enqueue({'x': 1})
    q.enqueue({'x': 2})
    q.close()

    result = loop_mod.run_health_check(detailed=True)
    assert result['checks']['disk_queue']['depth'] == 2


def test_detailed_health_backend_reports_when_unconfigured(isolated_home, monkeypatch):
    monkeypatch.delenv('SOLEN_BACKEND_URL', raising=False)
    result = loop_mod.run_health_check(detailed=True)
    assert result['checks']['backend'] == {'ok': True, 'configured': False}


def test_detailed_health_backend_reports_unreachable(isolated_home, monkeypatch):
    monkeypatch.setenv('SOLEN_BACKEND_URL', 'http://127.0.0.1:1')  # closed port
    result = loop_mod.run_health_check(detailed=True)
    backend = result['checks']['backend']
    assert backend['configured'] is True
    assert backend['ok'] is False


def test_health_check_legacy_bool_signature(isolated_home, monkeypatch):
    # Without detailed=True the caller still gets a bool — the CLI's
    # backwards-compatible path.
    monkeypatch.delenv('SOLEN_BACKEND_URL', raising=False)
    assert loop_mod.run_health_check() in (True, False)


def test_cli_health_prints_checks(isolated_home, monkeypatch, capsys):
    from apps.agent.solen_agent.cli import main

    monkeypatch.delenv('SOLEN_BACKEND_URL', raising=False)
    rc = main(['--health'])
    out = capsys.readouterr().out.strip()
    body = json.loads(out)
    assert rc == 0
    assert body['health'] == 'ok'
    assert 'checks' in body
    assert 'disk_queue' in body['checks']
