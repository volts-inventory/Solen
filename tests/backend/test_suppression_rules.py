"""Suppression rule CRUD + ingest-time auto-suppression."""

from __future__ import annotations


def _enroll(client) -> tuple[str, str]:
    r = client.post(
        '/v1/agents/enroll',
        json={'org_token': 'test-org-token', 'hostname': 'h1', 'os': 'linux'},
    )
    body = r.json()
    return body['agent_id'], body['api_key']


def test_list_active_filters_expiry_in_sql(db_session):
    """Finding 11: `list_active` pushes the expiry predicate into SQL, so an
    expired or inactive rule is excluded by the query (not a Python filter)."""
    import datetime as dt

    from apps.backend.app.db.models import AlertSuppressionRule, Organization
    from apps.backend.app.repositories.suppression import SuppressionRuleRepository

    org = Organization(name='o', org_token_hash='x')
    db_session.add(org)
    db_session.commit()
    now = dt.datetime(2026, 6, 4, 12, 0, 0)

    rows = [
        AlertSuppressionRule(org_id=org.id, name='live-no-expiry', active=True),
        AlertSuppressionRule(
            org_id=org.id, name='live-future', active=True,
            expires_at=now + dt.timedelta(hours=1),
        ),
        AlertSuppressionRule(
            org_id=org.id, name='expired', active=True,
            expires_at=now - dt.timedelta(hours=1),
        ),
        AlertSuppressionRule(org_id=org.id, name='inactive', active=False),
    ]
    db_session.add_all(rows)
    db_session.commit()

    active = SuppressionRuleRepository(db_session).list_active(org.id, now=now)
    names = {r.name for r in active}
    assert names == {'live-no-expiry', 'live-future'}


def _post_alert(client, aid: str, key: str, idem: str, **fields) -> dict:
    payload = {
        'idempotency_key': idem,
        'kind': fields.pop('kind', 'inference'),
        'severity': fields.pop('severity', 'high'),
        'ts': fields.pop('ts', 1),
        **fields,
    }
    r = client.post(
        '/v1/alerts/batch',
        json={'alerts': [payload]},
        headers={'X-Agent-Id': aid, 'X-API-Key': key},
    )
    return r.json()


def test_create_rejects_empty_matcher(client):
    _enroll(client)
    r = client.post(
        '/v1/admin/suppression_rules',
        json={'name': 'broken'},
        headers={'X-Org-Token': 'test-org-token'},
    )
    assert r.status_code == 422


def test_create_lists_and_deletes_rule(client):
    _enroll(client)
    create = client.post(
        '/v1/admin/suppression_rules',
        json={
            'name': 'quiet inference',
            'match_kind': 'inference',
            'reason': 'noisy detector',
        },
        headers={'X-Org-Token': 'test-org-token'},
    )
    assert create.status_code == 201
    rule = create.json()
    assert rule['target_state'] == 'suppressed'
    assert rule['active'] is True

    listing = client.get(
        '/v1/admin/suppression_rules',
        headers={'X-Org-Token': 'test-org-token'},
    ).json()
    assert listing['total'] == 1

    audit = client.get(
        '/v1/admin/audit?action=suppression_rule.create',
        headers={'X-Org-Token': 'test-org-token'},
    ).json()
    assert audit['total'] == 1

    delete = client.delete(
        f'/v1/admin/suppression_rules/{rule["id"]}',
        headers={'X-Org-Token': 'test-org-token'},
    )
    assert delete.status_code == 204

    listing = client.get(
        '/v1/admin/suppression_rules',
        headers={'X-Org-Token': 'test-org-token'},
    ).json()
    assert listing['total'] == 0


def test_ingest_auto_suppresses_matching_alert(client):
    aid, key = _enroll(client)
    client.post(
        '/v1/admin/suppression_rules',
        json={
            'name': 'noisy inference',
            'match_kind': 'inference',
            'match_severity': 'high',
            'reason': 'expected from canary host',
        },
        headers={'X-Org-Token': 'test-org-token'},
    )
    out = _post_alert(client, aid, key, 'a1')
    assert out['accepted'] == 1

    listing = client.get(
        '/v1/admin/alerts',
        headers={'X-Org-Token': 'test-org-token'},
    ).json()
    row = listing['items'][0]
    assert row['state'] == 'suppressed'
    assert 'expected from canary host' in (row['note'] or '')


def test_inactive_rule_does_not_suppress(client):
    aid, key = _enroll(client)
    created = client.post(
        '/v1/admin/suppression_rules',
        json={'name': 'paused', 'match_kind': 'inference', 'active': False},
        headers={'X-Org-Token': 'test-org-token'},
    ).json()
    assert created['active'] is False

    _post_alert(client, aid, key, 'a1')
    listing = client.get(
        '/v1/admin/alerts',
        headers={'X-Org-Token': 'test-org-token'},
    ).json()
    assert listing['items'][0]['state'] == 'new'


def test_payload_substring_matcher(client):
    aid, key = _enroll(client)
    client.post(
        '/v1/admin/suppression_rules',
        json={'name': 'flaky', 'match_payload_substring': 'canary'},
        headers={'X-Org-Token': 'test-org-token'},
    )
    _post_alert(client, aid, key, 'a1', features={'host': 'canary-1'})
    _post_alert(client, aid, key, 'a2', features={'host': 'prod-1'})
    listing = client.get(
        '/v1/admin/alerts',
        headers={'X-Org-Token': 'test-org-token'},
    ).json()
    by_idem = {a['idempotency_key']: a for a in listing['items']}
    assert by_idem['a1']['state'] == 'suppressed'
    assert by_idem['a2']['state'] == 'new'
