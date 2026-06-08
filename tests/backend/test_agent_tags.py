"""Tests for agent tagging and tag-filtered listing."""

from __future__ import annotations


def _enroll(client, hostname: str = 'h1') -> str:
    r = client.post(
        '/v1/agents/enroll',
        json={'org_token': 'test-org-token', 'hostname': hostname, 'os': 'linux'},
    )
    return r.json()['agent_id']


def test_default_tags_empty(client):
    aid = _enroll(client)
    r = client.get('/v1/agents', headers={'X-Org-Token': 'test-org-token'})
    item = next(i for i in r.json()['items'] if i['id'] == aid)
    assert item['tags'] == []


def test_set_tags_normalizes_and_dedupes(client):
    aid = _enroll(client)
    r = client.put(
        f'/v1/admin/agents/{aid}/tags',
        json={'tags': ['  Prod ', 'PROD', 'eu-west', '']},
        headers={'X-Org-Token': 'test-org-token'},
    )
    assert r.status_code == 200
    assert r.json()['tags'] == ['prod', 'eu-west']


def test_set_tags_404_for_unknown_agent(client):
    _enroll(client)  # seed org
    r = client.put(
        '/v1/admin/agents/00000000-0000-0000-0000-000000000000/tags',
        json={'tags': ['x']},
        headers={'X-Org-Token': 'test-org-token'},
    )
    assert r.status_code == 404


def test_list_filters_by_tag(client):
    a1 = _enroll(client, 'h1')
    a2 = _enroll(client, 'h2')
    _enroll(client, 'h3')
    client.put(
        f'/v1/admin/agents/{a1}/tags',
        json={'tags': ['prod']},
        headers={'X-Org-Token': 'test-org-token'},
    )
    client.put(
        f'/v1/admin/agents/{a2}/tags',
        json={'tags': ['lab', 'prod']},
        headers={'X-Org-Token': 'test-org-token'},
    )
    # a3 untagged

    r = client.get('/v1/agents?tag=prod', headers={'X-Org-Token': 'test-org-token'})
    body = r.json()
    assert body['total'] == 2
    ids = {i['id'] for i in body['items']}
    assert ids == {a1, a2}


def test_set_tags_requires_org_token(client):
    aid = _enroll(client)
    r = client.put(f'/v1/admin/agents/{aid}/tags', json={'tags': ['x']})
    assert r.status_code == 401
