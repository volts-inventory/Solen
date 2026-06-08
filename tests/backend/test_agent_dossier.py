"""Per-agent dossier API + console page."""

from __future__ import annotations


def _enroll(client, hostname='h1') -> tuple[str, str]:
    r = client.post(
        '/v1/agents/enroll',
        json={'org_token': 'test-org-token', 'hostname': hostname, 'os': 'linux'},
    )
    body = r.json()
    return body['agent_id'], body['api_key']


def test_dossier_aggregates_alerts_and_audit(client):
    aid, key = _enroll(client)
    other_aid, other_key = _enroll(client, hostname='h2')

    headers = {'X-Agent-Id': aid, 'X-API-Key': key}
    body = client.post(
        '/v1/alerts/batch',
        json={
            'alerts': [
                {'idempotency_key': 'a1', 'kind': 'inference', 'severity': 'high', 'ts': 1},
                {'idempotency_key': 'a2', 'kind': 'drift', 'severity': 'medium', 'ts': 2},
            ]
        },
        headers=headers,
    ).json()
    target_alert = body['ids'][0]

    # Audit row scoped to this agent's alert.
    client.patch(
        f'/v1/admin/alerts/{target_alert}/state',
        json={'state': 'acked'},
        headers={'X-Org-Token': 'test-org-token'},
    )
    # Audit row scoped to the OTHER agent — must not leak in.
    other_body = client.post(
        '/v1/alerts/batch',
        json={'alerts': [{'idempotency_key': 'o1', 'kind': 'inference', 'severity': 'high', 'ts': 1}]},
        headers={'X-Agent-Id': other_aid, 'X-API-Key': other_key},
    ).json()
    client.patch(
        f'/v1/admin/alerts/{other_body["ids"][0]}/state',
        json={'state': 'acked'},
        headers={'X-Org-Token': 'test-org-token'},
    )

    r = client.get(
        f'/v1/admin/agents/{aid}/dossier',
        headers={'X-Org-Token': 'test-org-token'},
    )
    assert r.status_code == 200
    dossier = r.json()
    assert dossier['agent']['id'] == aid
    assert len(dossier['recent_alerts']) == 2
    assert any(ev['action'] == 'alert.state_changed' for ev in dossier['recent_audit'])
    # No leakage from the other agent.
    audit_target_ids = {ev['target_id'] for ev in dossier['recent_audit']}
    assert other_body['ids'][0] not in audit_target_ids


def test_dossier_returns_404_for_unknown_agent(client):
    _enroll(client)
    r = client.get(
        '/v1/admin/agents/does-not-exist/dossier',
        headers={'X-Org-Token': 'test-org-token'},
    )
    assert r.status_code == 404


