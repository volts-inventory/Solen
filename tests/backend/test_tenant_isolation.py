"""Cross-org (tenant) isolation negative tests.

The org token (`X-Org-Token`) is the trust boundary between tenants. These
tests stand up a *second* org alongside the seeded default one and prove that
org A can never read or mutate org B's data:

* model artifacts: A cannot GET or promote B's artifact (404), and an agent
  of A never receives B's active model.
* alerts: A cannot read or change the triage state of B's alerts.
* retention: A's manual sweep only ever touches A's own alerts.
"""

from __future__ import annotations

from apps.backend.app.db.models import Organization
from apps.backend.app.repositories.model_artifacts import ModelArtifactRepository

ORG_A = {'X-Org-Token': 'test-org-token'}
ORG_B = {'X-Org-Token': 'second-org-token'}


def _make_second_org(client, db_session) -> int:
    """Seed org A (the default, lazily created on first enroll) and create a
    second org B with its own token. Returns org B's id.
    """
    # Enrolling on the default token materializes org A's row.
    _enroll(client, 'test-org-token', 'a-seed')
    org = Organization(name='Second Org', org_token='second-org-token')
    db_session.add(org)
    db_session.commit()
    db_session.refresh(org)
    return org.id


def _enroll(client, token: str, hostname: str) -> tuple[str, str]:
    r = client.post(
        '/v1/agents/enroll',
        json={'org_token': token, 'hostname': hostname, 'os': 'linux'},
    )
    assert r.status_code == 200, r.text
    body = r.json()
    return body['agent_id'], body['api_key']


def _make_artifact(db_session, org_id: int, *, sha: str) -> int:
    """Insert a candidate artifact directly for `org_id` and return its id."""
    repo = ModelArtifactRepository(db_session)
    row = repo.create_candidate(
        org_id,
        content={'weights': [0.0], 'feature_names': ['x'], 'threshold': 0.5},
        sha256=sha,
        metrics={},
        n_samples=1,
        n_positive=1,
        n_negative=0,
    )
    return row.id


# --- model artifacts -------------------------------------------------------


def test_org_a_cannot_get_org_b_model_artifact(client, db_session):
    org_b = _make_second_org(client, db_session)
    art_b = _make_artifact(db_session, org_b, sha='b' * 64)

    # Org A authenticates fine but the artifact belongs to B -> 404, never leak.
    r = client.get(f'/v1/admin/models/{art_b}', headers=ORG_A)
    assert r.status_code == 404
    assert r.json()['detail'] == 'model_not_found'


def test_org_a_cannot_promote_org_b_model_artifact(client, db_session):
    org_b = _make_second_org(client, db_session)
    art_b = _make_artifact(db_session, org_b, sha='b' * 64)

    r = client.post(f'/v1/admin/models/{art_b}/promote', json={}, headers=ORG_A)
    assert r.status_code == 404
    assert r.json()['detail'] == 'model_not_found'

    # And B's artifact was NOT promoted as a side effect.
    db_session.expire_all()
    active = ModelArtifactRepository(db_session).get_active(org_b)
    assert active is None


def test_agent_of_org_a_does_not_receive_org_b_active_model(client, db_session):
    org_b = _make_second_org(client, db_session)
    art_b = _make_artifact(db_session, org_b, sha='b' * 64)
    # Promote B's artifact so B has an active model.
    promoted = ModelArtifactRepository(db_session).promote(org_b, art_b)
    assert promoted is not None and promoted.status == 'active'

    # An agent enrolled in org A must NOT see B's active model.
    a_agent, a_key = _enroll(client, 'test-org-token', 'a-host')
    r = client.get(f'/v1/agents/{a_agent}/model', headers={'X-API-Key': a_key})
    assert r.status_code == 404
    assert r.json()['detail'] == 'no_active_model'


# --- alerts ----------------------------------------------------------------


def _post_alert(client, agent_id: str, key: str, idem: str) -> str:
    r = client.post(
        '/v1/alerts/batch',
        json={'alerts': [{
            'idempotency_key': idem,
            'kind': 'inference',
            'severity': 'high',
            'ts': 1,
        }]},
        headers={'X-Agent-Id': agent_id, 'X-API-Key': key},
    )
    assert r.status_code == 200, r.text
    return r.json()['ids'][0]


def test_org_a_cannot_read_org_b_alerts(client, db_session):
    _make_second_org(client, db_session)
    b_agent, b_key = _enroll(client, 'second-org-token', 'b-host')
    b_alert = _post_alert(client, b_agent, b_key, 'b-alert')

    # A's listing never contains B's alert.
    listing = client.get('/v1/admin/alerts', headers=ORG_A).json()
    assert b_alert not in [a['id'] for a in listing['items']]

    # And a direct fetch of B's alert id under A's token is a 404.
    r = client.get(f'/v1/admin/alerts/{b_alert}', headers=ORG_A)
    assert r.status_code == 404
    assert r.json()['detail'] == 'alert_not_found'


def test_org_a_cannot_mutate_org_b_alert_state(client, db_session):
    _make_second_org(client, db_session)
    b_agent, b_key = _enroll(client, 'second-org-token', 'b-host')
    b_alert = _post_alert(client, b_agent, b_key, 'b-alert')

    # State change under A's token must not resolve B's alert.
    r = client.patch(
        f'/v1/admin/alerts/{b_alert}/state',
        json={'state': 'resolved'},
        headers=ORG_A,
    )
    assert r.status_code == 404

    # B still sees its alert in the original 'new' state.
    listing = client.get('/v1/admin/alerts', headers=ORG_B).json()
    states = {a['id']: a['state'] for a in listing['items']}
    assert states.get(b_alert) == 'new'


# --- retention -------------------------------------------------------------


def test_retention_run_only_purges_callers_own_org(client, db_session):
    """Org A's manual sweep must never purge or report org B's alerts."""
    import datetime as dt

    from apps.backend.app.db.models import Alert

    _make_second_org(client, db_session)
    a_agent, a_key = _enroll(client, 'test-org-token', 'a-host')
    b_agent, b_key = _enroll(client, 'second-org-token', 'b-host')

    a_alert = _post_alert(client, a_agent, a_key, 'a-alert')
    b_alert = _post_alert(client, b_agent, b_key, 'b-alert')

    # Make both alerts old.
    old = dt.datetime.now(dt.UTC).replace(tzinfo=None) - dt.timedelta(days=30)
    for aid in (a_alert, b_alert):
        row = db_session.query(Alert).filter(Alert.id == aid).first()
        row.received_at = old
        db_session.add(row)
    db_session.commit()

    # Both orgs set a retention window so each is *eligible* for a sweep.
    client.put('/v1/admin/retention', json={'alert_retention_days': 7}, headers=ORG_A)
    client.put('/v1/admin/retention', json={'alert_retention_days': 7}, headers=ORG_B)

    # A triggers its own sweep.
    body = client.post('/v1/admin/retention/run', headers=ORG_A).json()
    assert body['count'] == 1
    from apps.backend.app.core.security import hash_org_token

    assert {r['org_id'] for r in body['results']} == {db_session.query(Organization)
                                                      .filter(Organization.org_token_hash
                                                              == hash_org_token('test-org-token'))
                                                      .first().id}

    # B's old alert is untouched (A never triggered the system-wide sweep).
    db_session.expire_all()
    assert db_session.query(Alert).filter(Alert.id == b_alert).first() is not None
    assert db_session.query(Alert).filter(Alert.id == a_alert).first() is None
