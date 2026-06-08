"""Per-org rate limit on POST /v1/admin/webhook/test.

The route runs a synchronous (single-attempt) webhook delivery inside the
request handler, so it's a self-inflicted blocking-IO surface. The middleware
throttles it tightly and keys the bucket on the org token (not the source IP)
so one operator credential can't drive repeated blocking deliveries.
"""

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
    from apps.backend.app.core import middleware

    monkeypatch.setattr(middleware, '_WEBHOOK_TEST_BUCKET_LIMIT', 2)
    yield


def test_webhook_test_rate_limited_per_org(client, lower_limit):
    _enroll(client)
    headers = {'X-Org-Token': 'test-org-token'}

    # No webhook URL configured, so each call returns a fast 200 no-op — but the
    # middleware bucket still counts the request and trips after the limit.
    assert client.post('/v1/admin/webhook/test', json={}, headers=headers).status_code == 200
    assert client.post('/v1/admin/webhook/test', json={}, headers=headers).status_code == 200
    r = client.post('/v1/admin/webhook/test', json={}, headers=headers)
    assert r.status_code == 429
    assert r.json()['detail'] == 'rate_limited'
    assert 'Retry-After' in r.headers


def test_webhook_test_bucket_keyed_on_org(client, db_session, lower_limit):
    # Two different org tokens get independent buckets even from the same IP.
    from apps.backend.app.core import security
    from apps.backend.app.db import models

    _enroll(client)
    # Create a second org sharing the same client/IP.
    org2 = models.Organization(
        name='org2',
        org_token='second-org-token',
        org_token_hash=security.hash_org_token('second-org-token'),
    )
    db_session.add(org2)
    db_session.commit()

    h1 = {'X-Org-Token': 'test-org-token'}
    h2 = {'X-Org-Token': 'second-org-token'}
    # Exhaust org1's bucket.
    assert client.post('/v1/admin/webhook/test', json={}, headers=h1).status_code == 200
    assert client.post('/v1/admin/webhook/test', json={}, headers=h1).status_code == 200
    assert client.post('/v1/admin/webhook/test', json={}, headers=h1).status_code == 429
    # org2 still has its own fresh allowance.
    assert client.post('/v1/admin/webhook/test', json={}, headers=h2).status_code == 200
