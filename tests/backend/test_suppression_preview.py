"""Dry-run preview for suppression rules."""

from __future__ import annotations


def _enroll(client) -> tuple[str, str]:
    r = client.post(
        '/v1/agents/enroll',
        json={'org_token': 'test-org-token', 'hostname': 'h1', 'os': 'linux'},
    )
    body = r.json()
    return body['agent_id'], body['api_key']


def _post_alert(client, aid, key, idem, severity='high', kind='inference'):
    return client.post(
        '/v1/alerts/batch',
        json={
            'alerts': [
                {
                    'idempotency_key': idem,
                    'kind': kind,
                    'severity': severity,
                    'ts': 1,
                }
            ]
        },
        headers={'X-Agent-Id': aid, 'X-API-Key': key},
    )


def test_preview_counts_recent_matches(client):
    aid, key = _enroll(client)
    _post_alert(client, aid, key, 'a1', severity='high')
    _post_alert(client, aid, key, 'a2', severity='high')
    _post_alert(client, aid, key, 'a3', severity='low')

    r = client.post(
        '/v1/admin/suppression_rules/preview',
        json={
            'rule': {
                'name': 'high noise',
                'match_severity': 'high',
            },
            'hours': 24,
        },
        headers={'X-Org-Token': 'test-org-token'},
    )
    assert r.status_code == 200
    body = r.json()
    assert body['scanned'] == 3
    assert body['would_match'] == 2
    assert len(body['sample']) == 2
    assert all(s['severity'] == 'high' for s in body['sample'])


def test_preview_does_not_persist(client, db_session):
    aid, key = _enroll(client)
    _post_alert(client, aid, key, 'a1', severity='high')

    client.post(
        '/v1/admin/suppression_rules/preview',
        json={
            'rule': {
                'name': 'high noise',
                'match_severity': 'high',
            },
        },
        headers={'X-Org-Token': 'test-org-token'},
    )

    r = client.get('/v1/admin/suppression_rules', headers={'X-Org-Token': 'test-org-token'})
    assert r.json()['total'] == 0


def test_preview_rejects_empty_matcher(client):
    _enroll(client)
    r = client.post(
        '/v1/admin/suppression_rules/preview',
        json={'rule': {'name': 'empty'}},
        headers={'X-Org-Token': 'test-org-token'},
    )
    assert r.status_code == 422


def test_preview_caps_sample_at_25(client):
    aid, key = _enroll(client)
    for i in range(40):
        _post_alert(client, aid, key, f'a{i}', severity='high')
    r = client.post(
        '/v1/admin/suppression_rules/preview',
        json={
            'rule': {'name': 'high', 'match_severity': 'high'},
        },
        headers={'X-Org-Token': 'test-org-token'},
    )
    body = r.json()
    assert body['would_match'] == 40
    assert len(body['sample']) == 25
    assert body['scanned_cap_hit'] is False


def test_preview_scan_is_capped(client, monkeypatch):
    # The scan is bounded so a busy org can't be used to materialize a week of
    # alerts into memory. Shrink the cap so the test stays fast, then verify the
    # scan stops at the cap and flags the truncation.
    from apps.backend.app.api import admin as admin_mod

    monkeypatch.setattr(admin_mod, 'PREVIEW_SCAN_CAP', 3)
    aid, key = _enroll(client)
    for i in range(10):
        _post_alert(client, aid, key, f'a{i}', severity='high')

    r = client.post(
        '/v1/admin/suppression_rules/preview',
        json={'rule': {'name': 'high', 'match_severity': 'high'}},
        headers={'X-Org-Token': 'test-org-token'},
    )
    body = r.json()
    assert body['scanned'] == 3
    assert body['would_match'] == 3
    assert body['scanned_cap_hit'] is True
