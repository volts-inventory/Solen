"""Live-inspection probe queue: enqueue, agent poll, deliver, expire."""

from __future__ import annotations

import datetime as dt


def _enroll(client, hostname='h1') -> tuple[str, str]:
    r = client.post(
        '/v1/agents/enroll',
        json={'org_token': 'test-org-token', 'hostname': hostname, 'os': 'linux'},
    )
    body = r.json()
    return body['agent_id'], body['api_key']


def test_enqueue_lists_and_returns_id(client):
    aid, _ = _enroll(client)

    r = client.post(
        f'/v1/admin/agents/{aid}/probes',
        json={'kind': 'probe.processes', 'params': {}},
        headers={'X-Org-Token': 'test-org-token'},
    )
    assert r.status_code == 201
    probe = r.json()
    assert probe['status'] == 'pending'
    assert probe['kind'] == 'probe.processes'

    listing = client.get(
        f'/v1/admin/agents/{aid}/probes',
        headers={'X-Org-Token': 'test-org-token'},
    ).json()
    assert listing['total'] == 1
    assert listing['items'][0]['id'] == probe['id']

    audit = client.get(
        '/v1/admin/audit?action=probe.enqueued',
        headers={'X-Org-Token': 'test-org-token'},
    ).json()
    assert audit['total'] == 1


def test_enqueue_is_atomic_with_audit(client, db_session, monkeypatch):
    """The operator enqueue must land the probe and its audit row in ONE
    transaction (mirroring services/response.py). If the audit step fails the
    probe must be rolled back too — a destructive action never goes live with
    no audit trail. Previously the probe was committed first and the audit
    committed separately, so a failing audit left a live, untracked probe.
    """
    import pytest

    from apps.backend.app.api import probes as probes_mod
    from apps.backend.app.core.security import hash_org_token
    from apps.backend.app.db.models import AgentProbe, AuditEvent, Organization
    from apps.backend.app.schemas import ProbeRequest

    aid, _ = _enroll(client)
    org = db_session.query(Organization).filter(
        Organization.org_token_hash == hash_org_token('test-org-token')
    ).first()

    # Make staging the audit row blow up after the probe has been enqueued
    # (commit=False, so only flushed — not yet committed).
    def _boom(*args, **kwargs):
        raise RuntimeError('audit staging failed')

    monkeypatch.setattr(probes_mod, 'AuditEvent', _boom)

    # Call the endpoint directly with the shared session: the audit failure must
    # propagate cleanly (a destructive action never outlives a missing audit
    # trail) rather than leaving a half-applied write.
    body = ProbeRequest(kind='action.kill_pid', params={'pid': 999}, confirm=True)
    with pytest.raises(RuntimeError, match='audit staging failed'):
        probes_mod.enqueue_probe(aid, body, db=db_session, org=org)
    db_session.rollback()

    # Neither the probe nor an audit row was persisted (the flushed probe is
    # rolled back because the single commit never ran).
    assert db_session.query(AgentProbe).count() == 0
    assert (
        db_session.query(AuditEvent)
        .filter(AuditEvent.action == 'probe.enqueued')
        .count()
        == 0
    )


def test_enqueue_persists_probe_and_audit_together(client, db_session):
    """Normal path: a successful enqueue records both the probe and its audit
    row (the atomic commit lands both).
    """
    from apps.backend.app.db.models import AgentProbe, AuditEvent

    aid, _ = _enroll(client)
    r = client.post(
        f'/v1/admin/agents/{aid}/probes',
        json={'kind': 'probe.processes', 'params': {}},
        headers={'X-Org-Token': 'test-org-token'},
    )
    assert r.status_code == 201
    assert db_session.query(AgentProbe).count() == 1
    audit = (
        db_session.query(AuditEvent)
        .filter(AuditEvent.action == 'probe.enqueued')
        .one()
    )
    assert audit.details['probe_id'] == r.json()['id']
    assert audit.actor == 'org_token'


def test_action_requires_confirm(client):
    aid, _ = _enroll(client)
    r = client.post(
        f'/v1/admin/agents/{aid}/probes',
        json={'kind': 'action.kill_pid', 'params': {'pid': 999}, 'confirm': False},
        headers={'X-Org-Token': 'test-org-token'},
    )
    assert r.status_code == 400

    ok = client.post(
        f'/v1/admin/agents/{aid}/probes',
        json={'kind': 'action.kill_pid', 'params': {'pid': 999}, 'confirm': True},
        headers={'X-Org-Token': 'test-org-token'},
    )
    assert ok.status_code == 201


def test_unknown_kind_rejected(client):
    aid, _ = _enroll(client)
    r = client.post(
        f'/v1/admin/agents/{aid}/probes',
        json={'kind': 'shell.run', 'params': {}},
        headers={'X-Org-Token': 'test-org-token'},
    )
    assert r.status_code == 422


def test_decommissioned_agent_cannot_be_probed(client):
    aid, _ = _enroll(client)
    client.post(
        f'/v1/admin/agents/{aid}/decommission',
        headers={'X-Org-Token': 'test-org-token'},
    )
    r = client.post(
        f'/v1/admin/agents/{aid}/probes',
        json={'kind': 'probe.processes'},
        headers={'X-Org-Token': 'test-org-token'},
    )
    assert r.status_code == 409


def test_agent_pulls_pending_and_delivers_result(client):
    aid, key = _enroll(client)
    enqueued = client.post(
        f'/v1/admin/agents/{aid}/probes',
        json={'kind': 'probe.processes'},
        headers={'X-Org-Token': 'test-org-token'},
    ).json()
    probe_id = enqueued['id']

    pull = client.get(
        f'/v1/agents/{aid}/probes/pending',
        headers={'X-Agent-Id': aid, 'X-API-Key': key},
    )
    assert pull.status_code == 200
    items = pull.json()['items']
    assert len(items) == 1
    assert items[0]['id'] == probe_id
    assert items[0]['kind'] == 'probe.processes'

    # A second pull is empty — the row is dispatched, not pending.
    second_pull = client.get(
        f'/v1/agents/{aid}/probes/pending',
        headers={'X-Agent-Id': aid, 'X-API-Key': key},
    ).json()
    assert second_pull['items'] == []

    # Deliver result.
    res = client.post(
        f'/v1/agents/{aid}/probes/{probe_id}/result',
        json={'result': {'count': 3, 'processes': [{'pid': 1, 'name': 'init'}]}, 'error': None},
        headers={'X-Agent-Id': aid, 'X-API-Key': key},
    )
    assert res.status_code == 200
    body = res.json()
    assert body['status'] == 'completed'
    assert body['result']['count'] == 3

    # Operator-side fetch sees the completed row.
    detail = client.get(
        f'/v1/admin/probes/{probe_id}',
        headers={'X-Org-Token': 'test-org-token'},
    ).json()
    assert detail['status'] == 'completed'
    assert detail['result']['processes'][0]['pid'] == 1

    audit = client.get(
        '/v1/admin/audit?action=probe.completed',
        headers={'X-Org-Token': 'test-org-token'},
    ).json()
    assert audit['total'] == 1


def test_redelivery_is_idempotent_no_op(client):
    aid, key = _enroll(client)
    p = client.post(
        f'/v1/admin/agents/{aid}/probes',
        json={'kind': 'probe.system'},
        headers={'X-Org-Token': 'test-org-token'},
    ).json()
    client.get(f'/v1/agents/{aid}/probes/pending', headers={'X-Agent-Id': aid, 'X-API-Key': key})

    first = client.post(
        f'/v1/agents/{aid}/probes/{p["id"]}/result',
        json={'result': {'first': True}, 'error': None},
        headers={'X-Agent-Id': aid, 'X-API-Key': key},
    ).json()
    second = client.post(
        f'/v1/agents/{aid}/probes/{p["id"]}/result',
        json={'result': {'first': False}, 'error': None},
        headers={'X-Agent-Id': aid, 'X-API-Key': key},
    ).json()
    assert first['status'] == 'completed'
    assert second['result'] == first['result']  # second call did not overwrite


def test_expired_probes_are_swept(client, db_session):
    from apps.backend.app.db.models import AgentProbe

    aid, key = _enroll(client)
    p = client.post(
        f'/v1/admin/agents/{aid}/probes',
        json={'kind': 'probe.processes', 'ttl_secs': 60},
        headers={'X-Org-Token': 'test-org-token'},
    ).json()

    row = db_session.query(AgentProbe).filter(AgentProbe.id == p['id']).first()
    row.expires_at = dt.datetime.now(dt.UTC).replace(tzinfo=None) - dt.timedelta(minutes=5)
    db_session.add(row)
    db_session.commit()

    pull = client.get(
        f'/v1/agents/{aid}/probes/pending',
        headers={'X-Agent-Id': aid, 'X-API-Key': key},
    ).json()
    assert pull['items'] == []

    detail = client.get(
        f'/v1/admin/probes/{p["id"]}',
        headers={'X-Org-Token': 'test-org-token'},
    ).json()
    assert detail['status'] == 'expired'


def test_other_agents_cannot_pull_or_deliver(client):
    aid_a, key_a = _enroll(client, 'host-a')
    aid_b, key_b = _enroll(client, 'host-b')

    p = client.post(
        f'/v1/admin/agents/{aid_a}/probes',
        json={'kind': 'probe.processes'},
        headers={'X-Org-Token': 'test-org-token'},
    ).json()

    # B's pull does not return A's probe.
    pull = client.get(
        f'/v1/agents/{aid_b}/probes/pending',
        headers={'X-Agent-Id': aid_b, 'X-API-Key': key_b},
    ).json()
    assert pull['items'] == []

    # B cannot deliver against A's probe id.
    bad = client.post(
        f'/v1/agents/{aid_b}/probes/{p["id"]}/result',
        json={'result': {'evil': True}, 'error': None},
        headers={'X-Agent-Id': aid_b, 'X-API-Key': key_b},
    )
    assert bad.status_code == 404

    # A can still pull and finish normally.
    client.get(f'/v1/agents/{aid_a}/probes/pending', headers={'X-Agent-Id': aid_a, 'X-API-Key': key_a})
    fin = client.post(
        f'/v1/agents/{aid_a}/probes/{p["id"]}/result',
        json={'result': {'ok': True}, 'error': None},
        headers={'X-Agent-Id': aid_a, 'X-API-Key': key_a},
    ).json()
    assert fin['status'] == 'completed'


def test_result_with_error_lands_failed(client):
    aid, key = _enroll(client)
    p = client.post(
        f'/v1/admin/agents/{aid}/probes',
        json={'kind': 'probe.connections'},
        headers={'X-Org-Token': 'test-org-token'},
    ).json()
    client.get(f'/v1/agents/{aid}/probes/pending', headers={'X-Agent-Id': aid, 'X-API-Key': key})
    body = client.post(
        f'/v1/agents/{aid}/probes/{p["id"]}/result',
        json={'result': None, 'error': 'net_connections denied'},
        headers={'X-Agent-Id': aid, 'X-API-Key': key},
    ).json()
    assert body['status'] == 'failed'
    assert body['error'] == 'net_connections denied'
