"""Saved alert filter views — per-org named presets."""

from __future__ import annotations


def _headers():
    return {'X-Org-Token': 'test-org-token'}


def _enroll(client) -> tuple[str, str]:
    r = client.post(
        '/v1/agents/enroll',
        json={'org_token': 'test-org-token', 'hostname': 'h1', 'os': 'linux'},
    )
    body = r.json()
    return body['agent_id'], body['api_key']


def test_query_column_has_server_default():
    # The ORM column must carry a server_default matching migration 0023 so an
    # ORM-built schema and a migration-built schema agree on the DB-level
    # default for `query`.
    from apps.backend.app.db.models import AlertSavedView

    col = AlertSavedView.__table__.c.query
    assert col.server_default is not None
    assert col.server_default.arg == ''


def test_created_at_column_has_server_default():
    # 0023 shipped `created_at` NOT NULL with no server_default; migration 0025
    # (and this ORM column) backfill it so a raw INSERT doesn't violate NOT NULL.
    from apps.backend.app.db.models import AlertSavedView

    col = AlertSavedView.__table__.c.created_at
    assert col.server_default is not None
    assert 'timezone' in str(col.server_default.arg)


def test_create_catches_integrity_error_as_conflict(db_session):
    """Finding 6: a concurrent same-name create that slips past the Python
    pre-check trips the unique constraint; the repo must surface a
    SavedViewNameConflict (-> 409) rather than a raw IntegrityError (-> 500).
    """
    from apps.backend.app.db.models import AlertSavedView, Organization
    from apps.backend.app.repositories.saved_views import (
        AlertSavedViewRepository,
        SavedViewNameConflict,
    )
    from apps.backend.app.schemas.saved_views import AlertSavedViewIn

    org = Organization(name='o', org_token_hash='x')
    db_session.add(org)
    db_session.commit()
    org_id = org.id
    # Pre-insert a row directly so a later insert with the same name collides on
    # the unique constraint.
    db_session.add(AlertSavedView(org_id=org_id, name='dup', query=''))
    db_session.commit()

    repo = AlertSavedViewRepository(db_session)
    # Monkeypatch the pre-check away to simulate the concurrent-insert race:
    # the constraint, not the pre-check, is what must catch it.
    repo.list = lambda _org_id: []  # type: ignore[method-assign]
    try:
        repo.create(org_id, AlertSavedViewIn(name='dup', query=''))
        raise AssertionError('expected SavedViewNameConflict')
    except SavedViewNameConflict:
        pass


def test_create_and_list_views(client):
    _enroll(client)
    r = client.post(
        '/v1/admin/alert_views',
        json={'name': 'Critical inbox', 'query': 'severity=critical&state=new'},
        headers=_headers(),
    )
    assert r.status_code == 201
    created = r.json()
    assert created['name'] == 'Critical inbox'
    assert created['query'] == 'severity=critical&state=new'

    r = client.get('/v1/admin/alert_views', headers=_headers())
    assert r.status_code == 200
    body = r.json()
    assert body['total'] == 1
    assert body['items'][0]['name'] == 'Critical inbox'


def test_duplicate_name_rejected(client):
    _enroll(client)
    client.post(
        '/v1/admin/alert_views',
        json={'name': 'View A', 'query': ''},
        headers=_headers(),
    )
    r = client.post(
        '/v1/admin/alert_views',
        json={'name': 'View A', 'query': 'severity=high'},
        headers=_headers(),
    )
    assert r.status_code == 409


def test_delete_view(client):
    _enroll(client)
    r = client.post(
        '/v1/admin/alert_views',
        json={'name': 'V1', 'query': ''},
        headers=_headers(),
    )
    vid = r.json()['id']
    r = client.delete(f'/v1/admin/alert_views/{vid}', headers=_headers())
    assert r.status_code == 204
    r = client.get('/v1/admin/alert_views', headers=_headers())
    assert r.json()['total'] == 0


def test_delete_unknown_view_404(client):
    _enroll(client)
    r = client.delete('/v1/admin/alert_views/999', headers=_headers())
    assert r.status_code == 404


def test_create_audited(client):
    _enroll(client)
    client.post(
        '/v1/admin/alert_views',
        json={'name': 'V1', 'query': ''},
        headers=_headers(),
    )
    audit = client.get('/v1/admin/audit?action=alert_view.create', headers=_headers()).json()
    assert audit['total'] == 1
    assert audit['items'][0]['details'] == {'name': 'V1'}
