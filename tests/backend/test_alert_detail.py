"""Alert detail API endpoint and console page."""

from __future__ import annotations


def _enroll(client) -> tuple[str, str]:
    r = client.post(
        '/v1/agents/enroll',
        json={'org_token': 'test-org-token', 'hostname': 'h1', 'os': 'linux'},
    )
    body = r.json()
    return body['agent_id'], body['api_key']


def _alert(idem: str, **fields):
    payload = {
        'idempotency_key': idem,
        'kind': fields.pop('kind', 'inference'),
        'severity': fields.pop('severity', 'high'),
        'ts': fields.pop('ts', 1),
        **fields,
    }
    return payload


def test_detail_returns_alert_and_context(client):
    aid, key = _enroll(client)
    explain = [{'name': 'suspicious_names', 'value': 1, 'weight': 0.5, 'impact': 0.5}]
    headers = {'X-Agent-Id': aid, 'X-API-Key': key}
    body = client.post(
        '/v1/alerts/batch',
        json={
            'alerts': [
                _alert('a1', explain=explain, features={'foo': 1}),
                _alert('a2', explain=explain, features={'foo': 2}),  # coalesces
                _alert('a3', kind='drift', severity='medium'),
            ]
        },
        headers=headers,
    ).json()
    assert body['coalesced'] == 1

    alert_id = body['ids'][0]
    r = client.get(
        f'/v1/admin/alerts/{alert_id}',
        headers={'X-Org-Token': 'test-org-token'},
    )
    assert r.status_code == 200
    detail = r.json()
    assert detail['alert']['id'] == alert_id
    assert detail['alert']['occurrence_count'] == 2
    # The drift alert is from the same agent but different fingerprint —
    # shows up under neighbours, not fingerprint_history.
    fingerprint_ids = [r['id'] for r in detail['fingerprint_history']]
    neighbour_ids = [r['id'] for r in detail['recent_neighbours']]
    assert alert_id not in fingerprint_ids
    assert alert_id not in neighbour_ids
    drift_id = body['ids'][1]
    assert drift_id in neighbour_ids
    assert drift_id not in fingerprint_ids


def test_detail_404_on_missing(client):
    _enroll(client)
    r = client.get(
        '/v1/admin/alerts/does-not-exist',
        headers={'X-Org-Token': 'test-org-token'},
    )
    assert r.status_code == 404


def test_state_and_note_round_trip_via_api(client):
    """Triage flow used to live behind the console form; now it's the SPA's
    PATCH calls. Same observable result either way."""
    aid, key = _enroll(client)
    body = client.post(
        '/v1/alerts/batch',
        json={'alerts': [_alert('a1')]},
        headers={'X-Agent-Id': aid, 'X-API-Key': key},
    ).json()
    alert_id = body['ids'][0]

    org_headers = {'X-Org-Token': 'test-org-token'}
    r = client.patch(
        f'/v1/admin/alerts/{alert_id}/state',
        json={'state': 'acked'},
        headers=org_headers,
    )
    assert r.status_code == 200
    r = client.patch(
        f'/v1/admin/alerts/{alert_id}/note',
        json={'note': 'looked at it'},
        headers=org_headers,
    )
    assert r.status_code == 200

    detail = client.get(f'/v1/admin/alerts/{alert_id}', headers=org_headers).json()
    assert detail['alert']['state'] == 'acked'
    assert detail['alert']['note'] == 'looked at it'
