"""Tests for the agent decommission endpoint + console action."""

from __future__ import annotations


def _enroll(client) -> tuple[str, str]:
    r = client.post(
        '/v1/agents/enroll',
        json={'org_token': 'test-org-token', 'hostname': 'h1', 'os': 'linux'},
    )
    body = r.json()
    return body['agent_id'], body['api_key']


def test_decommission_marks_timestamp(client):
    aid, _key = _enroll(client)
    r = client.post(
        f'/v1/admin/agents/{aid}/decommission',
        headers={'X-Org-Token': 'test-org-token'},
    )
    assert r.status_code == 200
    body = r.json()
    assert body['decommissioned_at'] is not None


def test_decommission_is_idempotent(client):
    aid, _key = _enroll(client)
    first = client.post(
        f'/v1/admin/agents/{aid}/decommission',
        headers={'X-Org-Token': 'test-org-token'},
    ).json()['decommissioned_at']
    second = client.post(
        f'/v1/admin/agents/{aid}/decommission',
        headers={'X-Org-Token': 'test-org-token'},
    ).json()['decommissioned_at']
    assert first == second


def test_decommissioned_agent_cannot_heartbeat(client):
    aid, key = _enroll(client)
    client.post(
        f'/v1/admin/agents/{aid}/decommission',
        headers={'X-Org-Token': 'test-org-token'},
    )
    r = client.post(
        f'/v1/agents/{aid}/heartbeat',
        json={'uptime': 60},
        headers={'X-API-Key': key},
    )
    assert r.status_code == 403
    assert r.json()['detail'] == 'agent_decommissioned'


def test_decommissioned_agent_cannot_ingest_alerts(client):
    aid, key = _enroll(client)
    client.post(
        f'/v1/admin/agents/{aid}/decommission',
        headers={'X-Org-Token': 'test-org-token'},
    )
    r = client.post(
        '/v1/alerts/batch',
        json={
            'alerts': [
                {
                    'idempotency_key': 'a',
                    'kind': 'inference',
                    'severity': 'medium',
                    'ts': 1,
                }
            ]
        },
        headers={'X-Agent-Id': aid, 'X-API-Key': key},
    )
    assert r.status_code == 403


def test_decommission_404_when_missing(client):
    _enroll(client)
    r = client.post(
        '/v1/admin/agents/00000000-0000-0000-0000-000000000000/decommission',
        headers={'X-Org-Token': 'test-org-token'},
    )
    assert r.status_code == 404


def test_decommission_writes_audit_event(client):
    aid, _key = _enroll(client)
    client.post(
        f'/v1/admin/agents/{aid}/decommission',
        headers={'X-Org-Token': 'test-org-token'},
    )
    audit = client.get(
        '/v1/admin/audit?action=agent.decommissioned',
        headers={'X-Org-Token': 'test-org-token'},
    ).json()
    assert audit['total'] == 1
    assert audit['items'][0]['target_id'] == aid
