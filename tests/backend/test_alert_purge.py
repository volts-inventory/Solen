"""Tests for the admin alert purge endpoint."""

from __future__ import annotations

import datetime as dt


def _enroll(client) -> tuple[str, str]:
    r = client.post(
        '/v1/agents/enroll',
        json={'org_token': 'test-org-token', 'hostname': 'h1', 'os': 'linux'},
    )
    body = r.json()
    return body['agent_id'], body['api_key']


def _set_received_at(db_session, alert_id: str, when: dt.datetime) -> None:
    from apps.backend.app.db.models import Alert

    row = db_session.query(Alert).filter(Alert.id == alert_id).first()
    row.received_at = when
    db_session.add(row)
    db_session.commit()


def test_purge_removes_only_old_alerts(client, db_session):
    aid, key = _enroll(client)

    def post(idem):
        r = client.post(
            '/v1/alerts/batch',
            json={
                'alerts': [
                    {
                        'idempotency_key': idem,
                        'kind': 'inference',
                        'severity': 'low',
                        'ts': 1,
                    }
                ]
            },
            headers={'X-Agent-Id': aid, 'X-API-Key': key},
        )
        return r.json()['ids'][0]

    new_id = post('new')
    old_id = post('old')
    very_old_id = post('very_old')

    now = dt.datetime.now(dt.UTC).replace(tzinfo=None)
    _set_received_at(db_session, old_id, now - dt.timedelta(days=10))
    _set_received_at(db_session, very_old_id, now - dt.timedelta(days=60))

    r = client.post(
        '/v1/admin/alerts/purge',
        json={'older_than_days': 7},
        headers={'X-Org-Token': 'test-org-token'},
    )
    assert r.status_code == 200
    assert r.json()['purged'] == 2

    listing = client.get(
        '/v1/admin/alerts',
        headers={'X-Org-Token': 'test-org-token'},
    ).json()
    remaining = [a['id'] for a in listing['items']]
    assert new_id in remaining
    assert old_id not in remaining
    assert very_old_id not in remaining


def test_purge_validates_range(client):
    _enroll(client)
    r = client.post(
        '/v1/admin/alerts/purge',
        json={'older_than_days': 0},
        headers={'X-Org-Token': 'test-org-token'},
    )
    assert r.status_code == 422


def test_purge_no_audit_when_zero_rows(client):
    _enroll(client)
    client.post(
        '/v1/admin/alerts/purge',
        json={'older_than_days': 7},
        headers={'X-Org-Token': 'test-org-token'},
    )
    audit = client.get(
        '/v1/admin/audit?action=alert.purge',
        headers={'X-Org-Token': 'test-org-token'},
    ).json()
    assert audit['total'] == 0
