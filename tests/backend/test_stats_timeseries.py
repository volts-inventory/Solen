"""Tests for the hourly severity timeseries endpoint."""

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


def test_timeseries_returns_dense_buckets(client):
    _enroll(client)
    r = client.get(
        '/v1/admin/stats/timeseries?hours=6',
        headers={'X-Org-Token': 'test-org-token'},
    )
    body = r.json()
    assert r.status_code == 200
    assert body['hours'] == 6
    assert len(body['buckets']) == 6
    for bucket in body['buckets']:
        assert set(bucket['counts'].keys()) == {
            'info', 'low', 'medium', 'high', 'critical'
        }


def test_timeseries_counts_alerts_in_correct_bucket(client, db_session):
    aid, key = _enroll(client)
    r = client.post(
        '/v1/alerts/batch',
        json={
            'alerts': [
                {
                    'idempotency_key': 'a',
                    'kind': 'inference',
                    'severity': 'high',
                    'ts': 1,
                }
            ]
        },
        headers={'X-Agent-Id': aid, 'X-API-Key': key},
    )
    alert_id = r.json()['ids'][0]

    # Place the alert two hours back at minute 30 (so flooring matters).
    now = dt.datetime.now(dt.UTC).replace(tzinfo=None)
    two_hours_back = now.replace(minute=30, second=0, microsecond=0) - dt.timedelta(hours=2)
    _set_received_at(db_session, alert_id, two_hours_back)

    body = client.get(
        '/v1/admin/stats/timeseries?hours=4',
        headers={'X-Org-Token': 'test-org-token'},
    ).json()
    totals = [sum(b['counts'].values()) for b in body['buckets']]
    assert sum(totals) == 1
    high_sums = [b['counts']['high'] for b in body['buckets']]
    assert sum(high_sums) == 1


def test_timeseries_rejects_out_of_range_hours(client):
    _enroll(client)
    r = client.get(
        '/v1/admin/stats/timeseries?hours=0',
        headers={'X-Org-Token': 'test-org-token'},
    )
    assert r.status_code == 422
