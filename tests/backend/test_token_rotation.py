"""Tests for operator org-token rotation."""

from __future__ import annotations

import datetime as dt


def _enroll(client, token: str = 'test-org-token') -> None:
    client.post(
        '/v1/agents/enroll',
        json={'org_token': token, 'hostname': 'h1', 'os': 'linux'},
    )


def test_rotate_requires_org_token(client):
    r = client.post('/v1/admin/tokens/rotate', json={'grace_secs': 60})
    assert r.status_code == 401


def test_rotate_returns_new_token_and_keeps_grace(client):
    _enroll(client)
    r = client.post(
        '/v1/admin/tokens/rotate',
        json={'grace_secs': 60},
        headers={'X-Org-Token': 'test-org-token'},
    )
    assert r.status_code == 200
    body = r.json()
    new_token = body['org_token']
    assert new_token and new_token != 'test-org-token'

    # New token works.
    r2 = client.get('/v1/agents', headers={'X-Org-Token': new_token})
    assert r2.status_code == 200
    # Old token still works during grace.
    r3 = client.get('/v1/agents', headers={'X-Org-Token': 'test-org-token'})
    assert r3.status_code == 200


def test_rotate_writes_audit_event(client):
    _enroll(client)
    client.post(
        '/v1/admin/tokens/rotate',
        json={'grace_secs': 60},
        headers={'X-Org-Token': 'test-org-token'},
    )
    r = client.get(
        '/v1/admin/audit?action=token.rotated',
        headers={'X-Org-Token': 'test-org-token'},
    )
    assert r.json()['total'] == 1


def test_legacy_plaintext_token_authenticates_and_backfills_hash(client, db_session):
    """Finding 9: a pre-hash legacy row (plaintext `org_token`, NULL hash) must
    still authenticate — via a constant-time compare, not a SQL plaintext
    equality — and the hash is backfilled so the next lookup is hash-indexed.
    """
    from apps.backend.app.core.security import hash_org_token
    from apps.backend.app.db.models import Organization

    legacy_token = 'legacy-plaintext-token-xyz'
    org = Organization(name='legacy', org_token=legacy_token, org_token_hash=None)
    db_session.add(org)
    db_session.commit()
    org_id = org.id

    # First auth uses the legacy fallback and must succeed.
    r = client.get('/v1/agents', headers={'X-Org-Token': legacy_token})
    assert r.status_code == 200

    # The hash was backfilled, so the row now resolves by the indexed hash path.
    db_session.expire_all()
    refreshed = db_session.query(Organization).filter(Organization.id == org_id).first()
    assert refreshed.org_token_hash == hash_org_token(legacy_token)

    # A wrong token against the same un-hashed candidate set is still rejected.
    r_bad = client.get('/v1/agents', headers={'X-Org-Token': 'not-the-legacy-token'})
    assert r_bad.status_code == 401


def test_old_token_rejected_after_grace_expires(client, db_session):
    from apps.backend.app.db.models import Organization

    _enroll(client)
    r = client.post(
        '/v1/admin/tokens/rotate',
        json={'grace_secs': 60},
        headers={'X-Org-Token': 'test-org-token'},
    )
    new_token = r.json()['org_token']

    # Force the grace window to have already expired.
    org = db_session.query(Organization).first()
    org.prev_org_token_expires_at = dt.datetime.now(dt.UTC).replace(tzinfo=None) - dt.timedelta(minutes=5)
    db_session.add(org)
    db_session.commit()

    r_old = client.get('/v1/agents', headers={'X-Org-Token': 'test-org-token'})
    assert r_old.status_code == 401
    r_new = client.get('/v1/agents', headers={'X-Org-Token': new_token})
    assert r_new.status_code == 200
