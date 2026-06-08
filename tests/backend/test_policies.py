"""Tests for policy CRUD + agent polling with ETag."""

from __future__ import annotations

ORG_HEADERS = {'X-Org-Token': 'test-org-token'}


def _seed_org_via_enroll(client) -> tuple[str, str]:
    """Enrolling an agent on the default org token seeds the org row."""
    r = client.post(
        '/v1/agents/enroll',
        json={'org_token': 'test-org-token', 'hostname': 'h1', 'os': 'linux'},
    )
    body = r.json()
    return body['agent_id'], body['api_key']


def test_create_policy_requires_org_token(client):
    _seed_org_via_enroll(client)
    r = client.post('/v1/policies', json={'version': 'v2', 'rules': {}})
    assert r.status_code == 401


def test_create_and_list_policies(client):
    _seed_org_via_enroll(client)
    r = client.post(
        '/v1/policies',
        json={'version': 'v2', 'rules': {'block_ports': [4444]}, 'description': 'hardening'},
        headers=ORG_HEADERS,
    )
    assert r.status_code == 201
    created = r.json()
    assert created['version'] == 'v2'
    assert created['active'] is False

    listed = client.get('/v1/policies', headers=ORG_HEADERS).json()
    assert listed['total'] == 1
    assert listed['items'][0]['version'] == 'v2'


def test_duplicate_policy_version_rejected(client):
    _seed_org_via_enroll(client)
    body = {'version': 'v2', 'rules': {}}
    assert client.post('/v1/policies', json=body, headers=ORG_HEADERS).status_code == 201
    dup = client.post('/v1/policies', json=body, headers=ORG_HEADERS)
    assert dup.status_code == 409
    assert dup.json() == {'detail': 'version_already_exists'}


def test_create_policy_integrity_error_returns_409_not_500(client, monkeypatch):
    """The Python pre-check can't see a concurrent same-version create; the
    second writer trips `uq_policies_org_version`. The endpoint must catch the
    IntegrityError, roll back, and return the same 409 as the pre-check rather
    than a raw 500.
    """
    from sqlalchemy.exc import IntegrityError

    from apps.backend.app.repositories.policies import PolicyRepository

    _seed_org_via_enroll(client)

    def _boom(self, org_id, body):
        raise IntegrityError('insert', {}, Exception('uq_policies_org_version'))

    monkeypatch.setattr(PolicyRepository, 'create', _boom)

    r = client.post(
        '/v1/policies', json={'version': 'v2', 'rules': {}}, headers=ORG_HEADERS
    )
    assert r.status_code == 409
    assert r.json() == {'detail': 'version_already_exists'}


def test_activate_policy_deactivates_previous(client):
    _seed_org_via_enroll(client)
    a = client.post(
        '/v1/policies', json={'version': 'a', 'rules': {}, 'active': True}, headers=ORG_HEADERS
    ).json()
    b = client.post(
        '/v1/policies', json={'version': 'b', 'rules': {}}, headers=ORG_HEADERS
    ).json()
    assert a['active'] is True

    activated = client.post(
        f'/v1/policies/{b["id"]}/activate', headers=ORG_HEADERS
    ).json()
    assert activated['active'] is True

    listed = client.get('/v1/policies', headers=ORG_HEADERS).json()
    versions_active = {p['version']: p['active'] for p in listed['items']}
    assert versions_active == {'a': False, 'b': True}


def test_activate_integrity_error_surfaces_clean_conflict(client, db_session, monkeypatch):
    """A concurrent activate can trip the `uq_policies_one_active_per_org`
    partial unique index under Postgres. `activate()` must catch the
    IntegrityError, roll back, and raise the clean `ActivePolicyConflictError`
    rather than letting a raw 500 escape. The ORM now declares the partial
    index on SQLite too, but the deactivate-then-activate keeps the common
    path clean, so we simulate the DB rejecting the commit to exercise the
    race branch directly.
    """
    import pytest
    from sqlalchemy.exc import IntegrityError

    from apps.backend.app.db.models import Organization
    from apps.backend.app.repositories.policies import (
        ActivePolicyConflictError,
        PolicyRepository,
    )

    _seed_org_via_enroll(client)
    p = client.post(
        '/v1/policies', json={'version': 'p', 'rules': {}}, headers=ORG_HEADERS
    ).json()
    from apps.backend.app.core.security import hash_org_token

    org_id = db_session.query(Organization).filter(
        Organization.org_token_hash == hash_org_token('test-org-token')
    ).first().id

    repo = PolicyRepository(db_session)
    rolled_back: list[bool] = []
    real_rollback = db_session.rollback

    def _boom():
        raise IntegrityError('update', {}, Exception('uq_policies_one_active_per_org'))

    def _track_rollback():
        rolled_back.append(True)
        real_rollback()

    monkeypatch.setattr(db_session, 'commit', _boom)
    monkeypatch.setattr(db_session, 'rollback', _track_rollback)

    with pytest.raises(ActivePolicyConflictError):
        repo.activate(org_id, p['id'])
    assert rolled_back == [True]


def test_activate_endpoint_returns_409_not_500_on_conflict(client, monkeypatch):
    """The activate endpoint must catch `ActivePolicyConflictError` from the
    repo (a lost one-active-per-org race) and return a clean 409, not a 500.
    """
    from apps.backend.app.repositories.policies import (
        ActivePolicyConflictError,
        PolicyRepository,
    )

    _seed_org_via_enroll(client)
    p = client.post(
        '/v1/policies', json={'version': 'race', 'rules': {}}, headers=ORG_HEADERS
    ).json()

    def _conflict(self, org_id, policy_id):
        raise ActivePolicyConflictError('lost the race')

    monkeypatch.setattr(PolicyRepository, 'activate', _conflict)

    r = client.post(f'/v1/policies/{p["id"]}/activate', headers=ORG_HEADERS)
    assert r.status_code == 409
    assert r.json() == {'detail': 'active_policy_conflict'}


def test_agent_policy_returns_active_with_etag(client):
    aid, key = _seed_org_via_enroll(client)
    client.post(
        '/v1/policies',
        json={'version': 'v9', 'rules': {'mode': 'audit'}, 'active': True},
        headers=ORG_HEADERS,
    )
    r = client.get(
        f'/v1/agents/{aid}/policy',
        headers={'X-API-Key': key},
    )
    assert r.status_code == 200
    # ETag is RFC-7232 quoted.
    assert r.headers.get('etag') == '"v9"'
    body = r.json()
    assert body['version'] == 'v9'
    assert body['rules'] == {'mode': 'audit'}


def test_agent_policy_returns_304_when_etag_matches(client):
    aid, key = _seed_org_via_enroll(client)
    client.post(
        '/v1/policies',
        json={'version': 'v9', 'rules': {}, 'active': True},
        headers=ORG_HEADERS,
    )
    # Server accepts both quoted and unquoted forms of If-None-Match.
    for header in ('"v9"', 'v9'):
        r = client.get(
            f'/v1/agents/{aid}/policy',
            headers={'X-API-Key': key, 'If-None-Match': header},
        )
        assert r.status_code == 304, f'header={header!r}'
        assert r.headers.get('etag') == '"v9"'


def test_agent_policy_no_active_returns_v0(client):
    aid, key = _seed_org_via_enroll(client)
    r = client.get(
        f'/v1/agents/{aid}/policy',
        headers={'X-API-Key': key},
    )
    assert r.status_code == 200
    body = r.json()
    assert body['version'] == 'v0'
    assert body['rules'] == {}


def test_heartbeat_returns_active_policy_version(client):
    aid, key = _seed_org_via_enroll(client)
    client.post(
        '/v1/policies',
        json={'version': 'vNEW', 'rules': {}, 'active': True},
        headers=ORG_HEADERS,
    )
    hb = client.post(
        f'/v1/agents/{aid}/heartbeat',
        json={'uptime': 1, 'version': '0.3.0'},
        headers={'X-API-Key': key},
    ).json()
    assert hb == {'status': 'ok', 'policy_version': 'vNEW'}


def test_delete_policy(client):
    _seed_org_via_enroll(client)
    p = client.post(
        '/v1/policies', json={'version': 'kill', 'rules': {}}, headers=ORG_HEADERS
    ).json()
    r = client.delete(f'/v1/policies/{p["id"]}', headers=ORG_HEADERS)
    assert r.status_code == 204
    again = client.delete(f'/v1/policies/{p["id"]}', headers=ORG_HEADERS)
    assert again.status_code == 404
