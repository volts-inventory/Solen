"""Bulk add/remove of a tag across many agents."""

from __future__ import annotations


def _headers():
    return {'X-Org-Token': 'test-org-token'}


def _enroll(client, hostname='h1') -> str:
    r = client.post(
        '/v1/agents/enroll',
        json={'org_token': 'test-org-token', 'hostname': hostname, 'os': 'linux'},
    )
    return r.json()['agent_id']


def test_bulk_add_tag(client):
    a1 = _enroll(client, 'h1')
    a2 = _enroll(client, 'h2')
    r = client.patch(
        '/v1/admin/agents/tags/bulk',
        json={'agent_ids': [a1, a2], 'tag': 'prod', 'op': 'add'},
        headers=_headers(),
    )
    assert r.status_code == 200
    assert r.json() == {'updated': 2, 'missing': []}

    agents = client.get('/v1/agents', headers=_headers()).json()['items']
    for a in agents:
        assert 'prod' in a['tags']


def test_bulk_remove_tag(client):
    a1 = _enroll(client, 'h1')
    a2 = _enroll(client, 'h2')
    client.patch(
        '/v1/admin/agents/tags/bulk',
        json={'agent_ids': [a1, a2], 'tag': 'prod', 'op': 'add'},
        headers=_headers(),
    )
    r = client.patch(
        '/v1/admin/agents/tags/bulk',
        json={'agent_ids': [a1], 'tag': 'prod', 'op': 'remove'},
        headers=_headers(),
    )
    assert r.status_code == 200
    assert r.json() == {'updated': 1, 'missing': []}
    agents = {a['id']: a for a in client.get('/v1/agents', headers=_headers()).json()['items']}
    assert 'prod' not in agents[a1]['tags']
    assert 'prod' in agents[a2]['tags']


def test_bulk_unknown_agent_reported(client):
    a1 = _enroll(client, 'h1')
    r = client.patch(
        '/v1/admin/agents/tags/bulk',
        json={'agent_ids': [a1, 'no-such'], 'tag': 'eu', 'op': 'add'},
        headers=_headers(),
    )
    assert r.status_code == 200
    body = r.json()
    assert body['updated'] == 1
    assert body['missing'] == ['no-such']


def test_bulk_add_is_idempotent(client):
    a1 = _enroll(client)
    client.patch(
        '/v1/admin/agents/tags/bulk',
        json={'agent_ids': [a1], 'tag': 'eu', 'op': 'add'},
        headers=_headers(),
    )
    r = client.patch(
        '/v1/admin/agents/tags/bulk',
        json={'agent_ids': [a1], 'tag': 'eu', 'op': 'add'},
        headers=_headers(),
    )
    assert r.json() == {'updated': 0, 'missing': []}


def test_bulk_add_at_cap_is_not_counted(client, db_session):
    # When the agent is already at the 32-tag cap, `_normalize_tags` drops the
    # new tag — the bulk add must NOT report it as changed or persist a no-op.
    from apps.backend.app.db.models import Agent

    a1 = _enroll(client)
    agent = db_session.query(Agent).filter(Agent.id == a1).first()
    agent.tags = [f'tag{i}' for i in range(32)]
    db_session.commit()

    r = client.patch(
        '/v1/admin/agents/tags/bulk',
        json={'agent_ids': [a1], 'tag': 'overflow', 'op': 'add'},
        headers=_headers(),
    )
    assert r.status_code == 200
    assert r.json() == {'updated': 0, 'missing': []}

    agents = {a['id']: a for a in client.get('/v1/agents', headers=_headers()).json()['items']}
    assert 'overflow' not in agents[a1]['tags']
    assert len(agents[a1]['tags']) == 32
    # No audit event should be emitted for a no-op batch.
    audit = client.get('/v1/admin/audit?action=agent.tags_bulk', headers=_headers()).json()
    assert audit['total'] == 0


def test_bulk_audited(client):
    a1 = _enroll(client)
    client.patch(
        '/v1/admin/agents/tags/bulk',
        json={'agent_ids': [a1], 'tag': 'eu', 'op': 'add'},
        headers=_headers(),
    )
    audit = client.get('/v1/admin/audit?action=agent.tags_bulk', headers=_headers()).json()
    assert audit['total'] == 1
    assert audit['items'][0]['details']['op'] == 'add'
