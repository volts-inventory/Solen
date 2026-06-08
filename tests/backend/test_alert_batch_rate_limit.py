"""Tests for the per-IP rate limiter on /v1/alerts/batch."""

from __future__ import annotations

import pytest


def _enroll(client) -> tuple[str, str]:
    r = client.post(
        '/v1/agents/enroll',
        json={'org_token': 'test-org-token', 'hostname': 'h1', 'os': 'linux'},
    )
    body = r.json()
    return body['agent_id'], body['api_key']


@pytest.fixture
def lower_limit(monkeypatch):
    """Squash the limit to 3 so the test stays fast."""
    from apps.backend.app.core import middleware

    monkeypatch.setattr(middleware, '_ALERT_BUCKET_LIMIT', 3)
    yield


def test_alert_batch_rate_limit_kicks_in(client, lower_limit):
    aid, key = _enroll(client)

    def post_one(idem: str):
        return client.post(
            '/v1/alerts/batch',
            json={
                'alerts': [
                    {
                        'idempotency_key': idem,
                        'kind': 'inference',
                        'severity': 'low',
                        'ts': 1,
                    }
                ]
            },
            headers={'X-Agent-Id': aid, 'X-API-Key': key},
        )

    assert post_one('a').status_code == 200
    assert post_one('b').status_code == 200
    assert post_one('c').status_code == 200
    r = post_one('d')
    assert r.status_code == 429
    assert r.json()['detail'] == 'rate_limited'
    assert 'Retry-After' in r.headers


def test_alert_batch_under_limit_continues(client):
    """At the default 600/min ceiling, a normal test batch shouldn't trip."""
    aid, key = _enroll(client)
    for i in range(5):
        r = client.post(
            '/v1/alerts/batch',
            json={
                'alerts': [
                    {
                        'idempotency_key': f'k{i}',
                        'kind': 'inference',
                        'severity': 'low',
                        'ts': i,
                    }
                ]
            },
            headers={'X-Agent-Id': aid, 'X-API-Key': key},
        )
        assert r.status_code == 200
