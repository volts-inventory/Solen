"""Quiet-hours webhook gating: per-org window suppresses non-critical pages."""

from __future__ import annotations

import datetime as dt

import pytest

from apps.backend.app.services.quiet_hours import (
    in_quiet_hours,
    should_dispatch_in_quiet_hours,
)


def _enroll(client) -> tuple[str, str]:
    r = client.post(
        '/v1/agents/enroll',
        json={'org_token': 'test-org-token', 'hostname': 'h1', 'os': 'linux'},
    )
    body = r.json()
    return body['agent_id'], body['api_key']


def test_in_quiet_hours_standard_window():
    base = dt.datetime(2026, 5, 13, 10, 0)
    assert in_quiet_hours(9, 11, now=base) is True
    assert in_quiet_hours(9, 11, now=base.replace(hour=11)) is False
    assert in_quiet_hours(9, 11, now=base.replace(hour=8)) is False


def test_in_quiet_hours_wraps_midnight():
    base = dt.datetime(2026, 5, 13, 23, 0)
    assert in_quiet_hours(22, 7, now=base) is True
    assert in_quiet_hours(22, 7, now=base.replace(hour=3)) is True
    assert in_quiet_hours(22, 7, now=base.replace(hour=12)) is False


def test_in_quiet_hours_disabled_when_null_or_equal():
    base = dt.datetime(2026, 5, 13, 10, 0)
    assert in_quiet_hours(None, None, now=base) is False
    assert in_quiet_hours(None, 7, now=base) is False
    assert in_quiet_hours(9, 9, now=base) is False


def test_critical_bypasses_quiet_hours():
    assert should_dispatch_in_quiet_hours('critical') is True
    assert should_dispatch_in_quiet_hours('high') is False
    assert should_dispatch_in_quiet_hours('low') is False


def test_endpoint_persists_and_audits(client):
    _enroll(client)
    r = client.put(
        '/v1/admin/quiet_hours',
        json={'start': 22, 'end': 7},
        headers={'X-Org-Token': 'test-org-token'},
    )
    assert r.status_code == 200
    body = r.json()
    assert body == {'start': 22, 'end': 7}

    audit = client.get(
        '/v1/admin/audit?action=quiet_hours.updated',
        headers={'X-Org-Token': 'test-org-token'},
    ).json()
    assert audit['total'] == 1


def test_endpoint_rejects_half_window(client):
    _enroll(client)
    r = client.put(
        '/v1/admin/quiet_hours',
        json={'start': 22, 'end': None},
        headers={'X-Org-Token': 'test-org-token'},
    )
    assert r.status_code == 422


@pytest.fixture
def webhook_capture(monkeypatch):
    """Capture what `dispatch_alerts` would have delivered."""
    captured: list[dict] = []

    def fake_dispatch(alerts):
        captured.extend(alerts)

    monkeypatch.setenv('SOLEN_WEBHOOK_URL', 'http://webhook.local/x')
    from apps.backend.app.core.config import get_settings
    get_settings.cache_clear()
    from apps.backend.app.api import alerts as alerts_module
    monkeypatch.setattr(alerts_module, 'dispatch_alerts', fake_dispatch)
    yield captured
    get_settings.cache_clear()


def test_quiet_hours_suppresses_high_dispatches_critical(client, webhook_capture, monkeypatch):
    aid, key = _enroll(client)
    # Pin quiet hours to a window that includes "now".
    base = dt.datetime.now(dt.UTC).replace(tzinfo=None)
    hour = base.hour
    client.put(
        '/v1/admin/quiet_hours',
        json={'start': hour, 'end': (hour + 1) % 24},
        headers={'X-Org-Token': 'test-org-token'},
    )

    client.post(
        '/v1/alerts/batch',
        json={
            'alerts': [
                {'idempotency_key': 'a1', 'kind': 'inference', 'severity': 'high', 'ts': 1},
                {'idempotency_key': 'a2', 'kind': 'inference', 'severity': 'critical', 'ts': 2},
            ]
        },
        headers={'X-Agent-Id': aid, 'X-API-Key': key},
    )

    severities = sorted({a['severity'] for a in webhook_capture})
    assert severities == ['critical']
