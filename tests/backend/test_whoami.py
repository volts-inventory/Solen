"""Operator `whoami` endpoint."""

from __future__ import annotations


def _enroll(client) -> tuple[str, str]:
    r = client.post(
        '/v1/agents/enroll',
        json={'org_token': 'test-org-token', 'hostname': 'h1', 'os': 'linux'},
    )
    body = r.json()
    return body['agent_id'], body['api_key']


def test_whoami_returns_org_card(client):
    _enroll(client)
    _enroll(client)
    r = client.get('/v1/admin/whoami', headers={'X-Org-Token': 'test-org-token'})
    assert r.status_code == 200
    body = r.json()
    assert body['org_name'] == 'Test Org'
    assert body['agent_count'] == 2
    assert body['decommissioned_agent_count'] == 0
    assert body['has_grace_token'] is False
    assert body['grace_expires_at'] is None
    assert body['retention_days'] is None
    assert body['coalesce_window_secs'] is None


def test_whoami_reflects_token_rotation_grace(client):
    _enroll(client)
    r = client.post(
        '/v1/admin/tokens/rotate',
        json={'grace_secs': 60},
        headers={'X-Org-Token': 'test-org-token'},
    )
    new_token = r.json()['org_token']
    info = client.get('/v1/admin/whoami', headers={'X-Org-Token': new_token}).json()
    assert info['has_grace_token'] is True
    assert info['grace_expires_at'] is not None


def test_whoami_requires_org_token(client):
    r = client.get('/v1/admin/whoami')
    assert r.status_code == 401
