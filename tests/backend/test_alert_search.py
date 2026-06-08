"""Tests for free-text alert search (?q=)."""

from __future__ import annotations


def _enroll(client, hostname: str = 'h1') -> tuple[str, str]:
    r = client.post(
        '/v1/agents/enroll',
        json={'org_token': 'test-org-token', 'hostname': hostname, 'os': 'linux'},
    )
    body = r.json()
    return body['agent_id'], body['api_key']


def _ingest(client, aid: str, key: str, idem: str, **kw) -> str:
    base = {
        'idempotency_key': idem,
        'kind': 'inference',
        'severity': 'medium',
        'label': 1,
        'proba': 0.91,
        'ts': 1715000000,
    }
    base.update(kw)
    r = client.post(
        '/v1/alerts/batch',
        json={'alerts': [base]},
        headers={'X-Agent-Id': aid, 'X-API-Key': key},
    )
    return r.json()['ids'][0]


def test_search_matches_kind(client):
    aid, key = _enroll(client)
    _ingest(client, aid, key, 'a', kind='inference')
    _ingest(client, aid, key, 'b', kind='drift_alert')

    r = client.get(
        '/v1/admin/alerts?q=drift',
        headers={'X-Org-Token': 'test-org-token'},
    )
    body = r.json()
    assert body['total'] == 1
    assert body['items'][0]['kind'] == 'drift_alert'


def test_search_matches_payload_substring(client):
    aid, key = _enroll(client)
    _ingest(
        client,
        aid,
        key,
        'a',
        features={'parent_process': 'powershell.exe'},
    )
    _ingest(
        client,
        aid,
        key,
        'b',
        features={'parent_process': 'bash'},
    )

    r = client.get(
        '/v1/admin/alerts?q=powershell',
        headers={'X-Org-Token': 'test-org-token'},
    )
    body = r.json()
    assert body['total'] == 1
    assert body['items'][0]['idempotency_key'] == 'a'


def test_search_case_insensitive(client):
    aid, key = _enroll(client)
    _ingest(client, aid, key, 'a', kind='Inference')

    r = client.get(
        '/v1/admin/alerts?q=INFERENCE',
        headers={'X-Org-Token': 'test-org-token'},
    )
    assert r.json()['total'] == 1


def test_search_returns_empty_on_no_match(client):
    aid, key = _enroll(client)
    _ingest(client, aid, key, 'a', kind='inference')

    r = client.get(
        '/v1/admin/alerts?q=zzz-no-such-thing',
        headers={'X-Org-Token': 'test-org-token'},
    )
    assert r.json()['total'] == 0
