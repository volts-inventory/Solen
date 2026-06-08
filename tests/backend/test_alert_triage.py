"""Tests for alert triage state transitions and listing filters."""

from __future__ import annotations


def _enroll(client, hostname: str = 'h1') -> tuple[str, str]:
    r = client.post(
        '/v1/agents/enroll',
        json={'org_token': 'test-org-token', 'hostname': hostname, 'os': 'linux'},
    )
    body = r.json()
    return body['agent_id'], body['api_key']


def _alert(idem: str, **kw) -> dict:
    base = {
        'idempotency_key': idem,
        'kind': 'inference',
        'severity': 'medium',
        'label': 1,
        'proba': 0.91,
        'ts': 1715000000,
    }
    base.update(kw)
    return base


def _ingest(client, aid: str, key: str, idem: str, **kw) -> str:
    r = client.post(
        '/v1/alerts/batch',
        json={'alerts': [_alert(idem, **kw)]},
        headers={'X-Agent-Id': aid, 'X-API-Key': key},
    )
    return r.json()['ids'][0]


def test_new_alerts_default_to_state_new(client):
    aid, key = _enroll(client)
    _ingest(client, aid, key, 'a')
    r = client.get('/v1/admin/alerts', headers={'X-Org-Token': 'test-org-token'})
    assert r.status_code == 200
    assert r.json()['items'][0]['state'] == 'new'


def test_patch_alert_state_transitions(client):
    aid, key = _enroll(client)
    alert_id = _ingest(client, aid, key, 'a')
    for state in ('acked', 'resolved', 'suppressed', 'new'):
        r = client.patch(
            f'/v1/admin/alerts/{alert_id}/state',
            json={'state': state},
            headers={'X-Org-Token': 'test-org-token'},
        )
        assert r.status_code == 200, (state, r.text)
        assert r.json()['state'] == state


def test_patch_alert_state_rejects_invalid(client):
    aid, key = _enroll(client)
    alert_id = _ingest(client, aid, key, 'a')
    r = client.patch(
        f'/v1/admin/alerts/{alert_id}/state',
        json={'state': 'archived'},
        headers={'X-Org-Token': 'test-org-token'},
    )
    assert r.status_code == 422


def test_patch_alert_state_404_when_missing(client):
    _enroll(client)  # seed the default org
    r = client.patch(
        '/v1/admin/alerts/00000000-0000-0000-0000-000000000000/state',
        json={'state': 'acked'},
        headers={'X-Org-Token': 'test-org-token'},
    )
    assert r.status_code == 404


def test_patch_alert_state_requires_org_token(client):
    aid, key = _enroll(client)
    alert_id = _ingest(client, aid, key, 'a')
    r = client.patch(
        f'/v1/admin/alerts/{alert_id}/state',
        json={'state': 'acked'},
    )
    assert r.status_code == 401


def test_admin_list_filters_by_state_and_window(client):
    aid, key = _enroll(client)
    a = _ingest(client, aid, key, 'a', ts=1_000)
    b = _ingest(client, aid, key, 'b', ts=2_000)
    _ingest(client, aid, key, 'c', ts=3_000)
    client.patch(
        f'/v1/admin/alerts/{a}/state',
        json={'state': 'resolved'},
        headers={'X-Org-Token': 'test-org-token'},
    )
    client.patch(
        f'/v1/admin/alerts/{b}/state',
        json={'state': 'resolved'},
        headers={'X-Org-Token': 'test-org-token'},
    )

    r = client.get(
        '/v1/admin/alerts?state=resolved&since=1500&until=2500',
        headers={'X-Org-Token': 'test-org-token'},
    )
    body = r.json()
    assert body['total'] == 1
    assert body['items'][0]['id'] == b
