"""Threat-intel IOC feed: operator CRUD + validation + agent distribution."""

from __future__ import annotations

ORG = {'X-Org-Token': 'test-org-token'}
SHA = 'a' * 64


def _enroll(client, hostname='h1') -> tuple[str, str]:
    r = client.post(
        '/v1/agents/enroll',
        json={'org_token': 'test-org-token', 'hostname': hostname, 'os': 'linux'},
    )
    body = r.json()
    return body['agent_id'], body['api_key']


def _agent_headers(aid, key) -> dict:
    return {'X-API-Key': key}


def test_create_list_delete(client):
    _enroll(client)  # provisions the default org so X-Org-Token resolves
    r = client.post(
        '/v1/admin/iocs',
        json={'ioc_type': 'domain', 'value': 'evil.example', 'mitre': 'T1071'},
        headers=ORG,
    )
    assert r.status_code == 201
    ind = r.json()
    assert ind['ioc_type'] == 'domain'
    assert ind['value'] == 'evil.example'
    assert ind['severity'] == 'high'
    assert ind['active'] is True

    listing = client.get('/v1/admin/iocs', headers=ORG).json()
    assert listing['total'] == 1

    d = client.delete(f'/v1/admin/iocs/{ind["id"]}', headers=ORG)
    assert d.status_code == 204
    assert client.get('/v1/admin/iocs', headers=ORG).json()['total'] == 0

    # Audit rows for create + delete.
    audit = client.get('/v1/admin/audit?action=ioc.create', headers=ORG).json()
    assert audit['total'] == 1
    audit_del = client.get('/v1/admin/audit?action=ioc.delete', headers=ORG).json()
    assert audit_del['total'] == 1


def test_duplicate_rejected(client):
    _enroll(client)
    body = {'ioc_type': 'ip', 'value': '10.0.0.1'}
    assert client.post('/v1/admin/iocs', json=body, headers=ORG).status_code == 201
    assert client.post('/v1/admin/iocs', json=body, headers=ORG).status_code == 409


def test_create_ioc_integrity_error_returns_409_not_500(client, monkeypatch):
    """The Python pre-check can't see a concurrent same-indicator create; the
    second writer trips `uq_threat_indicators_org_type_value`. The endpoint
    must catch the IntegrityError, roll back, and return the same 409 as the
    pre-check rather than a raw 500.
    """
    from sqlalchemy.exc import IntegrityError

    from apps.backend.app.repositories.iocs import ThreatIndicatorRepository

    _enroll(client)

    def _boom(self, org_id, body):
        raise IntegrityError(
            'insert', {}, Exception('uq_threat_indicators_org_type_value')
        )

    monkeypatch.setattr(ThreatIndicatorRepository, 'create', _boom)

    r = client.post(
        '/v1/admin/iocs',
        json={'ioc_type': 'ip', 'value': '10.0.0.1'},
        headers=ORG,
    )
    assert r.status_code == 409
    assert r.json() == {'detail': 'indicator_already_exists'}


def test_bad_ioc_type_rejected(client):
    _enroll(client)
    r = client.post(
        '/v1/admin/iocs',
        json={'ioc_type': 'email', 'value': 'x@y.com'},
        headers=ORG,
    )
    assert r.status_code == 422


def test_empty_value_rejected(client):
    _enroll(client)
    r = client.post(
        '/v1/admin/iocs',
        json={'ioc_type': 'domain', 'value': '   '},
        headers=ORG,
    )
    assert r.status_code == 422


def test_bad_sha256_rejected(client):
    _enroll(client)
    r = client.post(
        '/v1/admin/iocs',
        json={'ioc_type': 'sha256', 'value': 'deadbeef'},
        headers=ORG,
    )
    assert r.status_code == 422


def test_sha256_lowercased(client):
    _enroll(client)
    r = client.post(
        '/v1/admin/iocs',
        json={'ioc_type': 'sha256', 'value': ('A' * 64)},
        headers=ORG,
    )
    assert r.status_code == 201
    assert r.json()['value'] == 'a' * 64


def test_single_create_lowercases_domain(client):
    """The single-POST path must normalize a domain (lowercase) the same way
    `bulk_upsert` does — otherwise an uppercase domain created via single-create
    and a lowercase one via bulk import would be two rows the unique constraint
    can't catch.
    """
    _enroll(client)
    r = client.post(
        '/v1/admin/iocs',
        json={'ioc_type': 'domain', 'value': 'EVIL.Example'},
        headers=ORG,
    )
    assert r.status_code == 201
    assert r.json()['value'] == 'evil.example'

    # The same domain via bulk import lands on the SAME row (upsert), not a dup.
    r2 = client.post(
        '/v1/admin/iocs/bulk',
        json={'indicators': [{'ioc_type': 'domain', 'value': 'evil.example'}]},
        headers=ORG,
    )
    assert r2.status_code == 200
    assert r2.json()['total'] == 1


def test_bulk_import_and_upsert(client):
    _enroll(client)
    r = client.post(
        '/v1/admin/iocs/bulk',
        json={
            'indicators': [
                {'ioc_type': 'domain', 'value': 'a.example'},
                {'ioc_type': 'ip', 'value': '1.2.3.4'},
                {'ioc_type': 'sha256', 'value': SHA, 'severity': 'critical'},
            ]
        },
        headers=ORG,
    )
    assert r.status_code == 200
    body = r.json()
    assert body['imported'] == 3
    assert body['total'] == 3

    # Re-import upserts: same count, metadata refreshed not duplicated.
    r2 = client.post(
        '/v1/admin/iocs/bulk',
        json={'indicators': [{'ioc_type': 'domain', 'value': 'a.example', 'severity': 'low'}]},
        headers=ORG,
    )
    assert r2.status_code == 200
    assert r2.json()['total'] == 3
    listing = client.get('/v1/admin/iocs', headers=ORG).json()
    dom = [i for i in listing['items'] if i['value'] == 'a.example'][0]
    assert dom['severity'] == 'low'

    audit = client.get('/v1/admin/audit?action=ioc.bulk_import', headers=ORG).json()
    assert audit['total'] == 2


def test_agent_distribution_shape(client):
    aid, key = _enroll(client)
    client.post(
        '/v1/admin/iocs/bulk',
        json={
            'indicators': [
                {'ioc_type': 'sha256', 'value': SHA, 'mitre': 'T1105'},
                {'ioc_type': 'domain', 'value': 'bad.example', 'severity': 'critical'},
                {'ioc_type': 'ip', 'value': '9.9.9.9'},
            ]
        },
        headers=ORG,
    )
    r = client.get(f'/v1/agents/{aid}/iocs', headers=_agent_headers(aid, key))
    assert r.status_code == 200
    feed = r.json()
    assert feed['sha256'] == [SHA]
    assert feed['domains'] == ['bad.example']
    assert feed['ips'] == ['9.9.9.9']
    assert feed['meta'][SHA]['mitre'] == 'T1105'
    assert feed['meta']['bad.example']['severity'] == 'critical'
    assert 'ETag' in r.headers


def test_agent_etag_304(client):
    aid, key = _enroll(client)
    client.post(
        '/v1/admin/iocs',
        json={'ioc_type': 'domain', 'value': 'bad.example'},
        headers=ORG,
    )
    r = client.get(f'/v1/agents/{aid}/iocs', headers=_agent_headers(aid, key))
    etag = r.headers['ETag']
    r2 = client.get(
        f'/v1/agents/{aid}/iocs',
        headers={**_agent_headers(aid, key), 'If-None-Match': etag},
    )
    assert r2.status_code == 304
    assert r2.content == b''

    # Mutating the active set changes the ETag → no longer 304.
    client.post(
        '/v1/admin/iocs',
        json={'ioc_type': 'ip', 'value': '5.5.5.5'},
        headers=ORG,
    )
    r3 = client.get(
        f'/v1/agents/{aid}/iocs',
        headers={**_agent_headers(aid, key), 'If-None-Match': etag},
    )
    assert r3.status_code == 200
    assert r3.headers['ETag'] != etag


def test_agent_only_active_returned(client):
    aid, key = _enroll(client)
    active = client.post(
        '/v1/admin/iocs',
        json={'ioc_type': 'domain', 'value': 'on.example', 'active': True},
        headers=ORG,
    ).json()
    client.post(
        '/v1/admin/iocs',
        json={'ioc_type': 'domain', 'value': 'off.example', 'active': False},
        headers=ORG,
    )
    feed = client.get(f'/v1/agents/{aid}/iocs', headers=_agent_headers(aid, key)).json()
    assert feed['domains'] == ['on.example']
    assert active['id']


def test_agent_only_own_org(client, monkeypatch):
    # Second org via direct DB insert; its indicator must not leak.
    from apps.backend.app.db import session as session_mod
    from apps.backend.app.db.models import Organization, ThreatIndicator

    db = session_mod._SessionLocal()
    other = Organization(name='Other', org_token='other-token')
    db.add(other)
    db.commit()
    db.refresh(other)
    db.add(ThreatIndicator(org_id=other.id, ioc_type='domain', value='other.example'))
    db.commit()
    db.close()

    aid, key = _enroll(client)
    client.post(
        '/v1/admin/iocs',
        json={'ioc_type': 'domain', 'value': 'mine.example'},
        headers=ORG,
    )
    feed = client.get(f'/v1/agents/{aid}/iocs', headers=_agent_headers(aid, key)).json()
    assert feed['domains'] == ['mine.example']
    assert 'other.example' not in feed['meta']


def test_feed_lowercases_mixed_case_sha256_in_both_lists(client):
    """A mixed-case sha256 stored directly (e.g. from a feed import / legacy
    row that skipped schema normalization) must appear lowercased in BOTH the
    detection list and the enforce subset, so the agent's case-sensitive
    comparison matches.
    """
    from apps.backend.app.core.security import hash_org_token
    from apps.backend.app.db import session as session_mod
    from apps.backend.app.db.models import Organization, ThreatIndicator

    aid, key = _enroll(client)
    db = session_mod._SessionLocal()
    org = db.query(Organization).filter(
        Organization.org_token_hash == hash_org_token('test-org-token')
    ).first()
    mixed = 'ABCDEF' + 'a' * 58  # 64 hex chars, mixed case
    db.add(ThreatIndicator(
        org_id=org.id, ioc_type='sha256', value=mixed, active=True, enforce=True
    ))
    db.commit()
    db.close()

    feed = client.get(f'/v1/agents/{aid}/iocs', headers=_agent_headers(aid, key)).json()
    assert feed['sha256'] == [mixed.lower()]
    assert feed['enforce']['sha256'] == [mixed.lower()]


def test_feed_import_rejects_oversized_body(client):
    """`ThreatFeedImportIn.data` is capped so an operator can't post an
    unbounded body."""
    _enroll(client)
    huge = 'x' * 8_000_001
    r = client.post(
        '/v1/admin/iocs/import',
        json={'format': 'csv', 'data': huge, 'source': 'feed:test'},
        headers=ORG,
    )
    assert r.status_code == 422
