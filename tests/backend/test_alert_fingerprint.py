"""Alert fingerprint coalescing.

A second incoming alert that shares `(agent_id, fingerprint)` with an
already-open row extends that row (`occurrence_count++`,
`last_seen_at = now`) instead of creating a new alert. Coalescing
only fires when the payload has enough structure to group on — naive
alerts with no `explain` or explicit `fingerprint` field are still
treated as distinct so retries can be told apart from fresh events.
"""

from __future__ import annotations


def _enroll(client) -> tuple[str, str]:
    r = client.post(
        '/v1/agents/enroll',
        json={'org_token': 'test-org-token', 'hostname': 'h1', 'os': 'linux'},
    )
    body = r.json()
    return body['agent_id'], body['api_key']


def _alert_with_explain(idem: str, drivers=('suspicious_names', 'unusual_ports')):
    return {
        'idempotency_key': idem,
        'kind': 'inference',
        'severity': 'high',
        'ts': 1,
        'explain': [{'name': d} for d in drivers],
    }


def test_coalesces_on_repeat_explain_signature(client):
    aid, key = _enroll(client)
    headers = {'X-Agent-Id': aid, 'X-API-Key': key}

    r1 = client.post(
        '/v1/alerts/batch',
        json={'alerts': [_alert_with_explain('a1')]},
        headers=headers,
    ).json()
    assert r1['accepted'] == 1
    assert r1['coalesced'] == 0

    r2 = client.post(
        '/v1/alerts/batch',
        json={'alerts': [_alert_with_explain('a2')]},
        headers=headers,
    ).json()
    assert r2['accepted'] == 0
    assert r2['coalesced'] == 1

    listing = client.get(
        '/v1/admin/alerts',
        headers={'X-Org-Token': 'test-org-token'},
    ).json()
    assert listing['total'] == 1
    assert listing['items'][0]['occurrence_count'] == 2
    assert listing['items'][0]['last_seen_at'] is not None


def test_distinct_drivers_do_not_coalesce(client):
    aid, key = _enroll(client)
    headers = {'X-Agent-Id': aid, 'X-API-Key': key}

    r = client.post(
        '/v1/alerts/batch',
        json={
            'alerts': [
                _alert_with_explain('a1', drivers=('suspicious_names',)),
                _alert_with_explain('a2', drivers=('unusual_ports',)),
            ]
        },
        headers=headers,
    ).json()
    assert r['accepted'] == 2
    assert r['coalesced'] == 0


def test_resolved_row_does_not_coalesce(client):
    aid, key = _enroll(client)
    headers = {'X-Agent-Id': aid, 'X-API-Key': key}

    r1 = client.post(
        '/v1/alerts/batch',
        json={'alerts': [_alert_with_explain('a1')]},
        headers=headers,
    ).json()
    alert_id = r1['ids'][0]
    client.patch(
        f'/v1/admin/alerts/{alert_id}/state',
        json={'state': 'resolved'},
        headers={'X-Org-Token': 'test-org-token'},
    )

    r2 = client.post(
        '/v1/alerts/batch',
        json={'alerts': [_alert_with_explain('a2')]},
        headers=headers,
    ).json()
    assert r2['accepted'] == 1
    assert r2['coalesced'] == 0


def test_alert_without_explain_does_not_coalesce(client):
    """Naive callers (no explain payload) keep the old one-row-per-event behavior."""
    aid, key = _enroll(client)
    headers = {'X-Agent-Id': aid, 'X-API-Key': key}

    def post(idem):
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
            headers=headers,
        ).json()

    a = post('x1')
    b = post('x2')
    assert a['coalesced'] == 0
    assert b['coalesced'] == 0
    assert b['accepted'] == 1
