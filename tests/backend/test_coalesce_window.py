"""Per-org coalesce-window override.

The admin endpoint stores the override; the ingest path honours it so
shrinking the window stops coalescing onto rows older than the new value.
"""

from __future__ import annotations

import datetime as dt

from apps.backend.app.db.models import Alert, Organization
from apps.backend.app.repositories.alerts import (
    FINGERPRINT_COALESCE_WINDOW,
    coalesce_window_for_org,
)


def _enroll(client) -> tuple[str, str]:
    r = client.post(
        '/v1/agents/enroll',
        json={'org_token': 'test-org-token', 'hostname': 'h1', 'os': 'linux'},
    )
    body = r.json()
    return body['agent_id'], body['api_key']


def _payload(idem: str) -> dict:
    return {
        'idempotency_key': idem,
        'kind': 'inference',
        'severity': 'high',
        'ts': 1,
        'explain': [{'name': 'suspicious_names'}, {'name': 'unusual_ports'}],
    }


def test_default_window_used_when_unset():
    org = Organization(id=1, name='o', org_token='t')
    assert coalesce_window_for_org(org) == FINGERPRINT_COALESCE_WINDOW
    assert coalesce_window_for_org(None) == FINGERPRINT_COALESCE_WINDOW


def test_override_is_bounded_to_safe_range():
    org = Organization(id=1, name='o', org_token='t', coalesce_window_secs=30)
    # Below floor — clamped, not honoured raw.
    assert coalesce_window_for_org(org).total_seconds() == 60


def test_admin_get_returns_null_initially(client):
    _enroll(client)
    r = client.get('/v1/admin/coalesce_window', headers={'X-Org-Token': 'test-org-token'})
    assert r.status_code == 200
    assert r.json() == {'coalesce_window_secs': None}


def test_admin_put_persists_and_audits(client, db_session):
    _enroll(client)
    r = client.put(
        '/v1/admin/coalesce_window',
        json={'coalesce_window_secs': 3600},
        headers={'X-Org-Token': 'test-org-token'},
    )
    assert r.status_code == 200
    assert r.json() == {'coalesce_window_secs': 3600}

    r = client.get('/v1/admin/audit?action=coalesce_window.updated', headers={'X-Org-Token': 'test-org-token'})
    assert r.status_code == 200
    items = r.json()['items']
    assert len(items) == 1
    assert items[0]['details'] == {'from': None, 'to': 3600}


def test_admin_put_rejects_zero(client):
    _enroll(client)
    r = client.put(
        '/v1/admin/coalesce_window',
        json={'coalesce_window_secs': 0},
        headers={'X-Org-Token': 'test-org-token'},
    )
    assert r.status_code == 422


def test_override_shrinks_window_so_old_row_does_not_coalesce(client, db_session):
    aid, key = _enroll(client)
    headers = {'X-Agent-Id': aid, 'X-API-Key': key}
    client.post('/v1/alerts/batch', json={'alerts': [_payload('a1')]}, headers=headers)

    # Backdate the existing row outside a tight window and shrink the window.
    row = db_session.query(Alert).filter(Alert.idempotency_key == 'a1').first()
    row.received_at = dt.datetime.utcnow() - dt.timedelta(minutes=10)
    row.last_seen_at = row.received_at
    db_session.commit()

    client.put(
        '/v1/admin/coalesce_window',
        json={'coalesce_window_secs': 60},
        headers={'X-Org-Token': 'test-org-token'},
    )

    r = client.post('/v1/alerts/batch', json={'alerts': [_payload('a2')]}, headers=headers)
    body = r.json()
    assert body['accepted'] == 1, 'fresh row expected outside the tight window'
    assert body['coalesced'] == 0
