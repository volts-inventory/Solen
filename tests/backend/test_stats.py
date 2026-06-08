"""Tests for the aggregated stats endpoint."""

from __future__ import annotations


def _enroll(client) -> tuple[str, str]:
    r = client.post(
        '/v1/agents/enroll',
        json={'org_token': 'test-org-token', 'hostname': 'h1', 'os': 'linux'},
    )
    body = r.json()
    return body['agent_id'], body['api_key']


def _alert(idem: str, **kw) -> dict:
    base = {
        'idempotency_key': idem,
        'kind': 'inference',
        'severity': 'medium',
        'label': 1,
        'proba': 0.5,
        'ts': 1715000000,
    }
    base.update(kw)
    return base


def test_stats_requires_org_token(client):
    r = client.get('/v1/admin/stats')
    assert r.status_code == 401


def test_stats_zeroes_for_fresh_org(client):
    _enroll(client)
    r = client.get('/v1/admin/stats', headers={'X-Org-Token': 'test-org-token'})
    body = r.json()
    assert body['alerts_24h_total'] == 0
    assert body['alerts_24h_by_severity']['high'] == 0
    assert body['agents_total'] == 1
    # `last_seen_at` is null until the agent heartbeats — so the agent
    # is counted as "stale" and not "online".
    assert body['agents_online'] == 0
    assert body['agents_stale'] == 1


def test_stats_counts_by_severity_and_state(client):
    aid, key = _enroll(client)
    client.post(
        '/v1/alerts/batch',
        json={
            'alerts': [
                _alert('a', severity='high'),
                _alert('b', severity='high'),
                _alert('c', severity='low'),
            ]
        },
        headers={'X-Agent-Id': aid, 'X-API-Key': key},
    )
    # Move one to resolved.
    aid2 = client.get(
        '/v1/admin/alerts',
        headers={'X-Org-Token': 'test-org-token'},
    ).json()['items'][0]['id']
    client.patch(
        f'/v1/admin/alerts/{aid2}/state',
        json={'state': 'resolved'},
        headers={'X-Org-Token': 'test-org-token'},
    )

    r = client.get('/v1/admin/stats', headers={'X-Org-Token': 'test-org-token'})
    body = r.json()
    assert body['alerts_24h_total'] == 3
    assert body['alerts_24h_by_severity']['high'] == 2
    assert body['alerts_24h_by_severity']['low'] == 1
    assert body['alerts_24h_by_state']['resolved'] == 1
    assert body['alerts_24h_by_state']['new'] == 2
