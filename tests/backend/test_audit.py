"""Tests for the append-only audit log."""

from __future__ import annotations


def _enroll(client) -> tuple[str, str]:
    r = client.post(
        '/v1/agents/enroll',
        json={'org_token': 'test-org-token', 'hostname': 'h1', 'os': 'linux'},
    )
    body = r.json()
    return body['agent_id'], body['api_key']


def _create_policy(client, version='v1', active=False) -> int:
    r = client.post(
        '/v1/policies',
        json={'version': version, 'rules': {}, 'active': active},
        headers={'X-Org-Token': 'test-org-token'},
    )
    return r.json()['id']


def test_audit_requires_org_token(client):
    r = client.get('/v1/admin/audit')
    assert r.status_code == 401


def test_policy_create_writes_audit(client):
    _enroll(client)  # seed org
    pid = _create_policy(client, 'v1')
    r = client.get('/v1/admin/audit', headers={'X-Org-Token': 'test-org-token'})
    body = r.json()
    assert body['total'] >= 1
    actions = [e['action'] for e in body['items']]
    assert 'policy.create' in actions
    create_event = next(e for e in body['items'] if e['action'] == 'policy.create')
    assert create_event['target_type'] == 'policy'
    assert create_event['target_id'] == str(pid)


def test_policy_lifecycle_writes_audit(client):
    _enroll(client)
    pid = _create_policy(client, 'v1')
    client.post(
        f'/v1/policies/{pid}/activate',
        headers={'X-Org-Token': 'test-org-token'},
    )
    client.delete(
        f'/v1/policies/{pid}',
        headers={'X-Org-Token': 'test-org-token'},
    )
    r = client.get('/v1/admin/audit', headers={'X-Org-Token': 'test-org-token'})
    actions = [e['action'] for e in r.json()['items']]
    assert 'policy.activate' in actions
    assert 'policy.delete' in actions


def test_alert_state_change_writes_audit_with_delta(client):
    aid, key = _enroll(client)
    r = client.post(
        '/v1/alerts/batch',
        json={'alerts': [{
            'idempotency_key': 'a',
            'kind': 'inference',
            'severity': 'high',
            'label': 1,
            'proba': 0.9,
            'ts': 1715000000,
        }]},
        headers={'X-Agent-Id': aid, 'X-API-Key': key},
    )
    alert_id = r.json()['ids'][0]
    client.patch(
        f'/v1/admin/alerts/{alert_id}/state',
        json={'state': 'acked'},
        headers={'X-Org-Token': 'test-org-token'},
    )
    # Idempotent re-PATCH should NOT write a duplicate audit event.
    client.patch(
        f'/v1/admin/alerts/{alert_id}/state',
        json={'state': 'acked'},
        headers={'X-Org-Token': 'test-org-token'},
    )
    r = client.get(
        '/v1/admin/audit?action=alert.state_changed',
        headers={'X-Org-Token': 'test-org-token'},
    )
    body = r.json()
    assert body['total'] == 1
    e = body['items'][0]
    assert e['target_type'] == 'alert'
    assert e['target_id'] == alert_id
    assert e['details'] == {'from': 'new', 'to': 'acked'}


def test_audit_filters_by_action(client):
    _enroll(client)
    _create_policy(client, 'v1')
    _create_policy(client, 'v2')
    r = client.get(
        '/v1/admin/audit?action=policy.create',
        headers={'X-Org-Token': 'test-org-token'},
    )
    body = r.json()
    assert body['total'] == 2
    assert all(e['action'] == 'policy.create' for e in body['items'])
