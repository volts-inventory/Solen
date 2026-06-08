"""Tests for the bulk-state and note endpoints."""

from __future__ import annotations


def _enroll(client) -> tuple[str, str]:
    r = client.post(
        '/v1/agents/enroll',
        json={'org_token': 'test-org-token', 'hostname': 'h1', 'os': 'linux'},
    )
    body = r.json()
    return body['agent_id'], body['api_key']


def _ingest(client, aid: str, key: str, idem: str) -> str:
    r = client.post(
        '/v1/alerts/batch',
        json={
            'alerts': [
                {
                    'idempotency_key': idem,
                    'kind': 'inference',
                    'severity': 'medium',
                    'label': 1,
                    'proba': 0.5,
                    'ts': 1715000000,
                }
            ]
        },
        headers={'X-Agent-Id': aid, 'X-API-Key': key},
    )
    return r.json()['ids'][0]


def test_bulk_state_update_marks_each_alert(client):
    aid, key = _enroll(client)
    ids = [_ingest(client, aid, key, f'k{i}') for i in range(3)]

    r = client.patch(
        '/v1/admin/alerts/state',
        json={'ids': ids, 'state': 'acked'},
        headers={'X-Org-Token': 'test-org-token'},
    )
    body = r.json()
    assert r.status_code == 200
    assert body['updated'] == 3
    assert body['missing'] == []

    r2 = client.get(
        '/v1/admin/alerts?state=acked',
        headers={'X-Org-Token': 'test-org-token'},
    )
    assert r2.json()['total'] == 3


def test_bulk_state_reports_missing_ids(client):
    aid, key = _enroll(client)
    real_id = _ingest(client, aid, key, 'k1')
    fake_id = '00000000-0000-0000-0000-000000000000'

    r = client.patch(
        '/v1/admin/alerts/state',
        json={'ids': [real_id, fake_id], 'state': 'resolved'},
        headers={'X-Org-Token': 'test-org-token'},
    )
    body = r.json()
    assert body['updated'] == 1
    assert body['missing'] == [fake_id]


def test_bulk_state_rejects_invalid_state(client):
    aid, key = _enroll(client)
    alert_id = _ingest(client, aid, key, 'k1')

    r = client.patch(
        '/v1/admin/alerts/state',
        json={'ids': [alert_id], 'state': 'archived'},
        headers={'X-Org-Token': 'test-org-token'},
    )
    assert r.status_code == 422


def test_bulk_state_emits_one_audit_event(client):
    aid, key = _enroll(client)
    ids = [_ingest(client, aid, key, f'k{i}') for i in range(2)]
    client.patch(
        '/v1/admin/alerts/state',
        json={'ids': ids, 'state': 'acked'},
        headers={'X-Org-Token': 'test-org-token'},
    )

    audit = client.get(
        '/v1/admin/audit?action=alert.state_bulk_changed',
        headers={'X-Org-Token': 'test-org-token'},
    ).json()
    assert audit['total'] == 1
    assert audit['items'][0]['details']['count'] == 2


def test_note_set_and_clear(client):
    aid, key = _enroll(client)
    alert_id = _ingest(client, aid, key, 'a')

    r = client.patch(
        f'/v1/admin/alerts/{alert_id}/note',
        json={'note': '  ops handed off to incident channel  '},
        headers={'X-Org-Token': 'test-org-token'},
    )
    assert r.status_code == 200
    assert r.json()['note'] == 'ops handed off to incident channel'

    r2 = client.patch(
        f'/v1/admin/alerts/{alert_id}/note',
        json={'note': ''},
        headers={'X-Org-Token': 'test-org-token'},
    )
    assert r2.json()['note'] is None


def test_note_404_for_unknown_alert(client):
    _enroll(client)
    r = client.patch(
        '/v1/admin/alerts/00000000-0000-0000-0000-000000000000/note',
        json={'note': 'x'},
        headers={'X-Org-Token': 'test-org-token'},
    )
    assert r.status_code == 404


def test_note_surfaces_in_listing(client):
    aid, key = _enroll(client)
    alert_id = _ingest(client, aid, key, 'a')
    client.patch(
        f'/v1/admin/alerts/{alert_id}/note',
        json={'note': 'see ticket #123'},
        headers={'X-Org-Token': 'test-org-token'},
    )

    r = client.get(
        '/v1/admin/alerts',
        headers={'X-Org-Token': 'test-org-token'},
    )
    assert r.json()['items'][0]['note'] == 'see ticket #123'
