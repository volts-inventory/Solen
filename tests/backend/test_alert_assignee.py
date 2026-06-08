"""Alert assignment to a named operator."""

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


def test_assign_alert_to_operator(client):
    aid, key = _enroll(client)
    _post_alert(client, aid, key, 'a1')
    r = client.get('/v1/admin/alerts', headers=_headers())
    alert_id = r.json()['items'][0]['id']

    r = client.patch(
        f'/v1/admin/alerts/{alert_id}/assignee',
        json={'assignee': 'alice@example.com'},
        headers=_headers(),
    )
    assert r.status_code == 200
    assert r.json()['assignee'] == 'alice@example.com'


def test_clear_assignment(client):
    aid, key = _enroll(client)
    _post_alert(client, aid, key, 'a1')
    alert_id = client.get('/v1/admin/alerts', headers=_headers()).json()['items'][0]['id']
    client.patch(
        f'/v1/admin/alerts/{alert_id}/assignee',
        json={'assignee': 'alice'},
        headers=_headers(),
    )
    r = client.patch(
        f'/v1/admin/alerts/{alert_id}/assignee',
        json={'assignee': ''},
        headers=_headers(),
    )
    assert r.status_code == 200
    assert r.json()['assignee'] is None


def test_filter_by_assignee_and_unassigned(client):
    aid, key = _enroll(client)
    _post_alert(client, aid, key, 'a1')
    _post_alert(client, aid, key, 'a2')
    items = client.get('/v1/admin/alerts', headers=_headers()).json()['items']
    client.patch(
        f'/v1/admin/alerts/{items[0]["id"]}/assignee',
        json={'assignee': 'bob'},
        headers=_headers(),
    )

    by_bob = client.get('/v1/admin/alerts?assignee=bob', headers=_headers()).json()
    assert by_bob['total'] == 1
    unassigned = client.get('/v1/admin/alerts?assignee=', headers=_headers()).json()
    assert unassigned['total'] == 1


def test_assignment_audited(client):
    aid, key = _enroll(client)
    _post_alert(client, aid, key, 'a1')
    alert_id = client.get('/v1/admin/alerts', headers=_headers()).json()['items'][0]['id']
    client.patch(
        f'/v1/admin/alerts/{alert_id}/assignee',
        json={'assignee': 'alice'},
        headers=_headers(),
    )
    audit = client.get('/v1/admin/audit?action=alert.assigned', headers=_headers()).json()
    assert audit['total'] == 1
    detail = audit['items'][0]['details']
    # Audit records presence/changed flags only — never the raw free-form
    # assignee string (PII) the operator supplied.
    assert detail == {'had_assignee': False, 'cleared': False, 'changed': True}
    assert 'to' not in detail
    assert 'from' not in detail


def test_filter_by_assignee_strips_value(client):
    # `set_assignee` stores a `.strip()`-ed value, so the `?assignee=` filter
    # must strip too — `bob` with surrounding whitespace should still match.
    aid, key = _enroll(client)
    _post_alert(client, aid, key, 'a1')
    items = client.get('/v1/admin/alerts', headers=_headers()).json()['items']
    client.patch(
        f'/v1/admin/alerts/{items[0]["id"]}/assignee',
        json={'assignee': '  bob  '},
        headers=_headers(),
    )
    stored = client.get('/v1/admin/alerts', headers=_headers()).json()['items'][0]
    assert stored['assignee'] == 'bob'

    padded = client.get('/v1/admin/alerts?assignee=%20bob%20', headers=_headers()).json()
    assert padded['total'] == 1
    # A whitespace-only filter collapses to the unassigned slice.
    ws_only = client.get('/v1/admin/alerts?assignee=%20%20', headers=_headers()).json()
    assert ws_only['total'] == 0


def test_assign_unknown_alert_404(client):
    _enroll(client)
    r = client.patch(
        '/v1/admin/alerts/unknown-id/assignee',
        json={'assignee': 'alice'},
        headers=_headers(),
    )
    assert r.status_code == 404
