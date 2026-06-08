"""Tests for the alert ingestion + listing API."""

from __future__ import annotations


def _enroll(client) -> tuple[str, str]:
    r = client.post(
        '/v1/agents/enroll',
        json={'org_token': 'test-org-token', 'hostname': 'h1', 'os': 'linux'},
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


def test_batch_requires_credentials(client):
    r = client.post('/v1/alerts/batch', json={'alerts': [_alert('a')]})
    assert r.status_code == 401
    assert r.json() == {'detail': 'missing_credentials'}


def test_batch_rejects_unknown_agent(client):
    r = client.post(
        '/v1/alerts/batch',
        json={'alerts': [_alert('a')]},
        headers={'X-Agent-Id': '00000000-0000-0000-0000-000000000000', 'X-API-Key': 'bogus'},
    )
    assert r.status_code == 403


def test_batch_rejects_invalid_severity(client):
    aid, key = _enroll(client)
    bad = _alert('a', severity='catastrophic')
    r = client.post(
        '/v1/alerts/batch',
        json={'alerts': [bad]},
        headers={'X-Agent-Id': aid, 'X-API-Key': key},
    )
    assert r.status_code == 422


def test_batch_inserts_and_dedupes(client):
    aid, key = _enroll(client)
    payload = {'alerts': [_alert('a'), _alert('b'), _alert('a')]}
    r = client.post(
        '/v1/alerts/batch',
        json=payload,
        headers={'X-Agent-Id': aid, 'X-API-Key': key},
    )
    assert r.status_code == 200
    body = r.json()
    # The second 'a' inside the same batch is treated as a duplicate too.
    assert body['accepted'] == 2
    assert body['duplicates'] == 1
    assert len(body['ids']) == 2

    # Same batch again — everything is a duplicate now.
    r2 = client.post(
        '/v1/alerts/batch',
        json=payload,
        headers={'X-Agent-Id': aid, 'X-API-Key': key},
    )
    assert r2.json() == {'accepted': 0, 'duplicates': 3, 'coalesced': 0, 'ids': []}


def test_list_returns_org_scoped_results_only(client):
    aid, key = _enroll(client)
    client.post(
        '/v1/alerts/batch',
        json={'alerts': [_alert('x', kind='drift', severity='high')]},
        headers={'X-Agent-Id': aid, 'X-API-Key': key},
    )

    r = client.get(
        '/v1/alerts',
        headers={'X-Agent-Id': aid, 'X-API-Key': key},
    )
    assert r.status_code == 200
    body = r.json()
    assert body['total'] == 1
    assert body['items'][0]['kind'] == 'drift'
    assert body['items'][0]['severity'] == 'high'
    assert body['items'][0]['agent_id'] == aid


def test_list_filters_by_kind_and_severity(client):
    aid, key = _enroll(client)
    client.post(
        '/v1/alerts/batch',
        json={
            'alerts': [
                _alert('a', kind='inference', severity='low'),
                _alert('b', kind='drift', severity='high'),
                _alert('c', kind='inference', severity='high'),
            ]
        },
        headers={'X-Agent-Id': aid, 'X-API-Key': key},
    )

    r = client.get(
        '/v1/alerts?kind=inference&severity=high',
        headers={'X-Agent-Id': aid, 'X-API-Key': key},
    )
    assert r.status_code == 200
    body = r.json()
    assert body['total'] == 1
    assert body['items'][0]['idempotency_key'] == 'c'


def test_list_pagination(client):
    aid, key = _enroll(client)
    client.post(
        '/v1/alerts/batch',
        json={'alerts': [_alert(f'k{i}') for i in range(5)]},
        headers={'X-Agent-Id': aid, 'X-API-Key': key},
    )

    page1 = client.get(
        '/v1/alerts?limit=2&offset=0',
        headers={'X-Agent-Id': aid, 'X-API-Key': key},
    ).json()
    page2 = client.get(
        '/v1/alerts?limit=2&offset=2',
        headers={'X-Agent-Id': aid, 'X-API-Key': key},
    ).json()
    assert page1['total'] == 5 and page2['total'] == 5
    assert len(page1['items']) == 2 and len(page2['items']) == 2
    page1_ids = {i['idempotency_key'] for i in page1['items']}
    page2_ids = {i['idempotency_key'] for i in page2['items']}
    assert page1_ids.isdisjoint(page2_ids)


def test_batch_max_size_enforced(client):
    aid, key = _enroll(client)
    too_many = {'alerts': [_alert(f'k{i}') for i in range(501)]}
    r = client.post(
        '/v1/alerts/batch',
        json=too_many,
        headers={'X-Agent-Id': aid, 'X-API-Key': key},
    )
    assert r.status_code == 422
