"""Per-org retention setting and background scheduler purge."""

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


def test_default_retention_is_null(client):
    _enroll(client)
    r = client.get('/v1/admin/retention', headers={'X-Org-Token': 'test-org-token'})
    assert r.status_code == 200
    assert r.json() == {'alert_retention_days': None}


def test_set_retention_persists_and_audits(client):
    _enroll(client)
    r = client.put(
        '/v1/admin/retention',
        json={'alert_retention_days': 7},
        headers={'X-Org-Token': 'test-org-token'},
    )
    assert r.status_code == 200
    assert r.json()['alert_retention_days'] == 7

    audit = client.get(
        '/v1/admin/audit?action=retention.updated',
        headers={'X-Org-Token': 'test-org-token'},
    ).json()
    assert audit['total'] == 1


def test_scheduler_purge_removes_old_alerts_for_configured_org(client, db_session):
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

    fresh = post('fresh')
    stale = post('stale')

    now = dt.datetime.now(dt.UTC).replace(tzinfo=None)
    _set_received_at(db_session, stale, now - dt.timedelta(days=10))

    # Org opted out — sweep is a no-op.
    r = client.post('/v1/admin/retention/run', headers={'X-Org-Token': 'test-org-token'})
    assert r.json()['count'] == 0

    client.put(
        '/v1/admin/retention',
        json={'alert_retention_days': 7},
        headers={'X-Org-Token': 'test-org-token'},
    )
    r = client.post('/v1/admin/retention/run', headers={'X-Org-Token': 'test-org-token'})
    body = r.json()
    assert body['count'] == 1
    assert body['results'][0]['purged'] == 1

    listing = client.get(
        '/v1/admin/alerts',
        headers={'X-Org-Token': 'test-org-token'},
    ).json()
    remaining = [a['id'] for a in listing['items']]
    assert fresh in remaining
    assert stale not in remaining


def test_retention_rejects_out_of_range(client):
    _enroll(client)
    r = client.put(
        '/v1/admin/retention',
        json={'alert_retention_days': 0},
        headers={'X-Org-Token': 'test-org-token'},
    )
    assert r.status_code == 422
