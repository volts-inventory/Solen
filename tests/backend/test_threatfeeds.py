"""Format-driven threat-intel import (STIX/CSV) + the enforce-gate safety model.

Covers the pure parsers, the import endpoint, the operator enforce-promotion,
and the agent distribution feed's separation of the detection set from the
exec-prevention `enforce` subset (imported feeds are detect-only until
promoted).
"""

from __future__ import annotations

import json

from apps.backend.app.services import threatfeeds

ORG = {'X-Org-Token': 'test-org-token'}
SHA_A = 'a' * 64
SHA_B = 'b' * 64


def _enroll(client, hostname='h1') -> tuple[str, str]:
    r = client.post(
        '/v1/agents/enroll',
        json={'org_token': 'test-org-token', 'hostname': hostname, 'os': 'linux'},
    )
    body = r.json()
    return body['agent_id'], body['api_key']


# --- pure parsers ----------------------------------------------------------

def _stix_bundle() -> str:
    return json.dumps({
        'type': 'bundle',
        'objects': [
            {
                'type': 'indicator', 'pattern_type': 'stix',
                'pattern': f"[file:hashes.'SHA-256' = '{SHA_A}']",
                'labels': ['malicious-activity'], 'name': 'evil.bin',
                'external_references': [
                    {'source_name': 'mitre-attack', 'external_id': 'T1105'}
                ],
            },
            {'type': 'indicator', 'pattern': "[ipv4-addr:value = '203.0.113.9']"},
            {'type': 'indicator', 'pattern': "[domain-name:value = 'bad.example']"},
            {'type': 'indicator', 'pattern': '[malformed'},  # skipped
            {'type': 'malware', 'name': 'not-an-indicator'},  # ignored
        ],
    })


def test_parse_stix_extracts_typed_indicators():
    inds, skipped = threatfeeds.parse_stix_bundle(_stix_bundle(), 'feed:test')
    by = {(i.ioc_type, i.value) for i in inds}
    assert ('sha256', SHA_A) in by
    assert ('ip', '203.0.113.9') in by
    assert ('domain', 'bad.example') in by
    # The malformed pattern is skipped, not fatal.
    assert skipped >= 1
    sha = next(i for i in inds if i.ioc_type == 'sha256')
    assert sha.mitre == 'T1105'
    assert sha.severity == 'critical'  # 'malicious-activity' label
    assert all(i.enforce is False for i in inds)  # detect-only on import


def test_parse_stix_garbage_is_safe():
    assert threatfeeds.parse_stix_bundle('not json', 'feed:x') == ([], 0)
    assert threatfeeds.parse_stix_bundle('{"objects": "nope"}', 'feed:x') == ([], 0)


def test_parse_csv_with_header_and_autodetect():
    csv_typed = 'type,value,severity,mitre\nsha256,%s,high,T1204\nip,198.51.100.7,medium,\n' % SHA_A
    inds, _ = threatfeeds.parse_csv(csv_typed, 'feed:csv')
    assert ('sha256', SHA_A) in {(i.ioc_type, i.value) for i in inds}
    assert ('ip', '198.51.100.7') in {(i.ioc_type, i.value) for i in inds}

    # No type column -> auto-detect from the value shape.
    csv_auto = 'indicator\n%s\n203.0.113.5\nbad.example\n' % SHA_B
    inds2, _ = threatfeeds.parse_csv(csv_auto, 'feed:csv')
    types = {i.ioc_type for i in inds2}
    assert types == {'sha256', 'ip', 'domain'}


def test_parse_csv_skips_bad_rows():
    csv_bad = 'type,value\nsha256,nothex\ndomain,\n'  # bad sha256 + empty value
    inds, skipped = threatfeeds.parse_csv(csv_bad, 'feed:csv')
    assert inds == []
    assert skipped == 2


def test_parse_csv_caps_parsed_indicators(monkeypatch):
    """Finding 7: the parsed indicator list is capped (not just the 8MB payload).
    Rows beyond the ceiling are dropped and counted as skipped."""
    monkeypatch.setattr(threatfeeds, 'MAX_FEED_INDICATORS', 3)
    rows = '\n'.join('10.0.0.%d' % i for i in range(10))
    csv_data = 'indicator\n' + rows + '\n'
    inds, skipped = threatfeeds.parse_csv(csv_data, 'feed:csv')
    assert len(inds) == 3
    assert skipped == 7


def test_parse_stix_caps_parsed_indicators(monkeypatch):
    monkeypatch.setattr(threatfeeds, 'MAX_FEED_INDICATORS', 2)
    objects = [
        {
            'type': 'indicator',
            'pattern': "[ipv4-addr:value = '10.0.0.%d']" % i,
        }
        for i in range(6)
    ]
    bundle = json.dumps({'type': 'bundle', 'objects': objects})
    inds, skipped = threatfeeds.parse_stix_bundle(bundle, 'feed:stix')
    assert len(inds) == 2
    assert skipped == 4


# --- import endpoint + enforce gate ---------------------------------------

def test_import_stix_is_detect_only_then_promote(client):
    _enroll(client)
    r = client.post(
        '/v1/admin/iocs/import',
        json={'format': 'stix', 'data': _stix_bundle(), 'source': 'feed:test'},
        headers=ORG,
    )
    assert r.status_code == 200
    body = r.json()
    assert body['imported'] == 3
    assert body['skipped'] >= 1
    assert body['source'] == 'feed:test'

    rows = client.get('/v1/admin/iocs', headers=ORG).json()['items']
    assert all(row['source'] == 'feed:test' for row in rows)
    assert all(row['enforce'] is False for row in rows)  # detect-only on import
    sha_row = next(row for row in rows if row['ioc_type'] == 'sha256')

    # Distribution feed: imported sha256 is in the detection set but NOT the
    # exec-prevention enforce subset.
    aid, key = _enroll(client, 'h2')
    feed = client.get(f'/v1/agents/{aid}/iocs', headers={'X-API-Key': key}).json()
    assert SHA_A in feed['sha256']
    assert SHA_A not in feed['enforce']['sha256']

    # Operator promotes the indicator -> now it drives enforcement.
    p = client.post(
        f'/v1/admin/iocs/{sha_row["id"]}/enforce',
        json={'enforce': True}, headers=ORG,
    )
    assert p.status_code == 200 and p.json()['enforce'] is True
    feed2 = client.get(f'/v1/agents/{aid}/iocs', headers={'X-API-Key': key}).json()
    assert SHA_A in feed2['enforce']['sha256']

    # Audit rows for the import and the promotion.
    assert client.get('/v1/admin/audit?action=ioc.feed_import', headers=ORG).json()['total'] == 1
    assert client.get('/v1/admin/audit?action=ioc.enforce', headers=ORG).json()['total'] == 1


def test_import_csv(client):
    _enroll(client)
    csv_data = 'type,value\nip,203.0.113.50\ndomain,evil.example\n'
    r = client.post(
        '/v1/admin/iocs/import',
        json={'format': 'csv', 'data': csv_data, 'source': 'feed:csv'},
        headers=ORG,
    )
    assert r.status_code == 200
    assert r.json()['imported'] == 2


def test_enforce_unknown_indicator_404(client):
    _enroll(client)
    r = client.post('/v1/admin/iocs/99999/enforce', json={'enforce': True}, headers=ORG)
    assert r.status_code == 404


def test_replace_clears_only_that_source(client):
    _enroll(client)
    # An operator-entered indicator and a first feed import.
    client.post('/v1/admin/iocs', json={'ioc_type': 'ip', 'value': '10.0.0.9'}, headers=ORG)
    client.post(
        '/v1/admin/iocs/import',
        json={'format': 'csv', 'data': 'type,value\nip,203.0.113.1\n', 'source': 'feed:a'},
        headers=ORG,
    )
    # Re-sync feed:a with replace -> its old rows go, the operator row stays.
    r = client.post(
        '/v1/admin/iocs/import',
        json={
            'format': 'csv', 'data': 'type,value\nip,203.0.113.2\n',
            'source': 'feed:a', 'replace': True,
        },
        headers=ORG,
    )
    assert r.status_code == 200
    values = {row['value'] for row in client.get('/v1/admin/iocs', headers=ORG).json()['items']}
    assert '10.0.0.9' in values          # operator-entered preserved
    assert '203.0.113.2' in values       # new feed row present
    assert '203.0.113.1' not in values   # old feed row replaced


def test_reimport_does_not_demote_promoted_indicator(client):
    """A feed re-sync (enforce=False) must not silently un-promote an
    indicator an operator deliberately promoted to enforcement."""
    _enroll(client)
    client.post(
        '/v1/admin/iocs/import',
        json={'format': 'csv', 'data': f'type,value\nsha256,{SHA_A}\n', 'source': 'feed:a'},
        headers=ORG,
    )
    row = client.get('/v1/admin/iocs', headers=ORG).json()['items'][0]
    client.post(f'/v1/admin/iocs/{row["id"]}/enforce', json={'enforce': True}, headers=ORG)
    # Re-import the same indicator from the feed.
    client.post(
        '/v1/admin/iocs/import',
        json={'format': 'csv', 'data': f'type,value\nsha256,{SHA_A}\n', 'source': 'feed:a'},
        headers=ORG,
    )
    after = client.get('/v1/admin/iocs', headers=ORG).json()['items'][0]
    assert after['enforce'] is True  # promotion preserved across re-import


def test_replace_reimport_does_not_demote_promoted_indicator(client):
    """A `replace` re-sync deletes then re-inserts the source's rows; it must
    still preserve an operator's enforce promotion (the old enforce-gate
    bypass silently demoted promoted hashes on a replace)."""
    _enroll(client)
    client.post(
        '/v1/admin/iocs/import',
        json={'format': 'csv', 'data': f'type,value\nsha256,{SHA_A}\n', 'source': 'feed:a'},
        headers=ORG,
    )
    row = client.get('/v1/admin/iocs', headers=ORG).json()['items'][0]
    client.post(f'/v1/admin/iocs/{row["id"]}/enforce', json={'enforce': True}, headers=ORG)

    # Re-sync the SAME hash from the feed with replace=True (delete + reinsert).
    r = client.post(
        '/v1/admin/iocs/import',
        json={
            'format': 'csv', 'data': f'type,value\nsha256,{SHA_A}\n',
            'source': 'feed:a', 'replace': True,
        },
        headers=ORG,
    )
    assert r.status_code == 200
    after = client.get('/v1/admin/iocs', headers=ORG).json()['items'][0]
    assert after['enforce'] is True  # promotion preserved across replace re-sync

    # And it still drives exec-prevention in the agent distribution feed.
    aid, key = _enroll(client, 'h2')
    feed = client.get(f'/v1/agents/{aid}/iocs', headers={'X-API-Key': key}).json()
    assert SHA_A in feed['enforce']['sha256']


def test_replace_reinsert_failure_rolls_back_delete(client, db_session, monkeypatch):
    """If the re-insert fails mid-replace, the delete must roll back: the
    source's rows are never left deleted with nothing inserted."""
    import pytest

    from apps.backend.app.repositories.iocs import ThreatIndicatorRepository
    from apps.backend.app.schemas import ThreatIndicatorIn
    from apps.backend.app.services import threatfeeds as tf

    # Seed one feed row directly (org_id 1 is the conftest test org).
    org_id = 1
    repo = ThreatIndicatorRepository(db_session)
    repo.bulk_upsert(
        org_id,
        [ThreatIndicatorIn(ioc_type='ip', value='203.0.113.77', source='feed:a')],
    )
    assert {r.value for r in repo.list(org_id) if r.source == 'feed:a'} == {'203.0.113.77'}

    # Force the re-insert to blow up AFTER delete_by_source(commit=False) ran.
    def raising_upsert(self, *a, **k):
        raise RuntimeError('insert failed')

    monkeypatch.setattr(ThreatIndicatorRepository, 'bulk_upsert', raising_upsert)

    new = [ThreatIndicatorIn(ioc_type='ip', value='203.0.113.88', source='feed:a')]
    with pytest.raises(RuntimeError):
        tf.import_indicators(db_session, org_id, new, source='feed:a', replace=True)
    db_session.rollback()

    # The original row survived because the delete was never committed.
    values = {r.value for r in repo.list(org_id) if r.source == 'feed:a'}
    assert '203.0.113.77' in values
    assert '203.0.113.88' not in values
