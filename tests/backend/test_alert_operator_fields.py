"""Operator-only fields (`assignee`, `note`) must not leak to agents.

The agent-facing `GET /v1/alerts` serializes an agent's own alerts. Operator
routing (`assignee`) and the operator's free-form triage `note` are operator
context and must be stripped from that response. The admin/console paths still
include them.
"""

from __future__ import annotations


def _headers():
    return {'X-Org-Token': 'test-org-token'}


def _enroll(client) -> tuple[str, str]:
    r = client.post(
        '/v1/agents/enroll',
        json={'org_token': 'test-org-token', 'hostname': 'h1', 'os': 'linux'},
    )
    body = r.json()
    return body['agent_id'], body['api_key']


def _post_alert(client, aid, key, idem):
    return client.post(
        '/v1/alerts/batch',
        json={
            'alerts': [
                {
                    'idempotency_key': idem,
                    'kind': 'inference',
                    'severity': 'high',
                    'ts': 1,
                }
            ]
        },
        headers={'X-Agent-Id': aid, 'X-API-Key': key},
    )


def test_agent_alerts_strip_operator_fields(client):
    aid, key = _enroll(client)
    _post_alert(client, aid, key, 'a1')
    alert_id = client.get('/v1/admin/alerts', headers=_headers()).json()['items'][0]['id']

    # Operator sets routing + a note via the admin API.
    client.patch(
        f'/v1/admin/alerts/{alert_id}/assignee',
        json={'assignee': 'alice@example.com'},
        headers=_headers(),
    )
    client.patch(
        f'/v1/admin/alerts/{alert_id}/note',
        json={'note': 'internal triage note'},
        headers=_headers(),
    )

    # Agent path: fields present in schema but nulled out.
    agent_item = client.get(
        '/v1/alerts',
        headers={'X-Agent-Id': aid, 'X-API-Key': key},
    ).json()['items'][0]
    assert agent_item['assignee'] is None
    assert agent_item['note'] is None

    # Admin path: fields surfaced for the operator.
    admin_item = client.get('/v1/admin/alerts', headers=_headers()).json()['items'][0]
    assert admin_item['assignee'] == 'alice@example.com'
    assert admin_item['note'] == 'internal triage note'


def test_admin_alert_detail_includes_operator_fields(client):
    aid, key = _enroll(client)
    _post_alert(client, aid, key, 'a1')
    alert_id = client.get('/v1/admin/alerts', headers=_headers()).json()['items'][0]['id']
    client.patch(
        f'/v1/admin/alerts/{alert_id}/assignee',
        json={'assignee': 'bob'},
        headers=_headers(),
    )
    detail = client.get(f'/v1/admin/alerts/{alert_id}', headers=_headers()).json()
    assert detail['alert']['assignee'] == 'bob'
