"""Tests for the admin (org-scoped) agent inventory endpoint."""

from __future__ import annotations


def _enroll(client, hostname: str = 'h1') -> str:
    r = client.post(
        '/v1/agents/enroll',
        json={'org_token': 'test-org-token', 'hostname': hostname, 'os': 'linux'},
    )
    return r.json()['agent_id']


def test_list_agents_requires_org_token(client):
    _enroll(client)
    r = client.get('/v1/agents')
    assert r.status_code == 401


def test_list_agents_filters_by_org(client):
    a1 = _enroll(client, 'h1')
    a2 = _enroll(client, 'h2')
    r = client.get('/v1/agents', headers={'X-Org-Token': 'test-org-token'})
    assert r.status_code == 200
    body = r.json()
    assert body['total'] == 2
    ids = {row['id'] for row in body['items']}
    assert ids == {a1, a2}
    hostnames = {row['hostname'] for row in body['items']}
    assert hostnames == {'h1', 'h2'}
