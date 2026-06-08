"""Threat-hunting query API: filters + facet aggregations over alerts."""

from __future__ import annotations

ORG = {'X-Org-Token': 'test-org-token'}


def _enroll(client, hostname='h1') -> tuple[str, str]:
    r = client.post(
        '/v1/agents/enroll',
        json={'org_token': 'test-org-token', 'hostname': hostname, 'os': 'linux'},
    )
    body = r.json()
    return body['agent_id'], body['api_key']


def _ingest(client, aid, key, alerts):
    r = client.post(
        '/v1/alerts/batch',
        json={'alerts': alerts},
        headers={'X-Agent-Id': aid, 'X-API-Key': key},
    )
    assert r.status_code == 200, r.text
    return r.json()


def _seed(client):
    """Spread alerts across kinds / severities / agents / techniques / time."""
    a1, k1 = _enroll(client, 'host-a')
    a2, k2 = _enroll(client, 'host-b')
    _ingest(
        client,
        a1,
        k1,
        [
            {
                'idempotency_key': 'e1',
                'kind': 'inference',
                'severity': 'high',
                'ts': 1000,
                'mitre_technique': 'T1059 Command Interpreter',
                'note_text': 'powershell encoded',
            },
            {
                'idempotency_key': 'e2',
                'kind': 'ioc',
                'severity': 'critical',
                'ts': 2000,
                'mitre_technique': 'T1105 Ingress Tool Transfer',
            },
            {
                'idempotency_key': 'e3',
                'kind': 'drift_alert',
                'severity': 'low',
                'ts': 3000,
            },
        ],
    )
    _ingest(
        client,
        a2,
        k2,
        [
            {
                'idempotency_key': 'e4',
                'kind': 'inference',
                'severity': 'medium',
                'ts': 4000,
                'mitre_technique': 'T1059 Command Interpreter',
            },
            {
                'idempotency_key': 'e5',
                'kind': 'memory_anomaly',
                'severity': 'critical',
                'ts': 5000,
                'mitre_technique': 'T1055 Process Injection',
            },
        ],
    )
    return a1, a2


def _hunt(client, **params):
    r = client.get('/v1/admin/hunt', params=params, headers=ORG)
    assert r.status_code == 200, r.text
    return r.json()


def test_no_filter_returns_all_with_facets(client):
    _seed(client)
    res = _hunt(client)
    assert res['total'] == 5
    f = res['facets']
    assert f['by_kind'] == {
        'inference': 2,
        'ioc': 1,
        'drift_alert': 1,
        'memory_anomaly': 1,
    }
    assert f['by_severity'] == {
        'high': 1,
        'critical': 2,
        'low': 1,
        'medium': 1,
    }
    # by_technique is a top-N list of [technique, count] pairs.
    tech = {t: c for t, c in f['by_technique']}
    assert tech['T1059 Command Interpreter'] == 2
    assert tech['T1105 Ingress Tool Transfer'] == 1
    assert tech['T1055 Process Injection'] == 1


def test_kind_filter(client):
    _seed(client)
    res = _hunt(client, kind='inference')
    assert res['total'] == 2
    assert res['facets']['by_kind'] == {'inference': 2}


def test_time_range_filter(client):
    _seed(client)
    res = _hunt(client, since=2000, until=4000)
    assert res['total'] == 3
    assert {i['ts'] for i in res['items']} == {2000, 3000, 4000}


def test_iso_time_range(client):
    _seed(client)
    # ts values are small epochs; an ISO until far in the future keeps all.
    res = _hunt(client, since='1970-01-01T00:00:00Z')
    assert res['total'] == 5


def test_min_severity_filter(client):
    _seed(client)
    res = _hunt(client, min_severity='high')
    # high (1) + critical (2) == 3
    assert res['total'] == 3
    assert set(res['facets']['by_severity']) <= {'high', 'critical'}


def test_exact_severity_filter(client):
    _seed(client)
    res = _hunt(client, severity='critical')
    assert res['total'] == 2


def test_technique_filter(client):
    _seed(client)
    res = _hunt(client, technique='T1059')
    assert res['total'] == 2
    for item in res['items']:
        assert 'T1059' in item['technique']


def test_agent_filter(client):
    a1, _a2 = _seed(client)
    res = _hunt(client, agent_id=a1)
    assert res['total'] == 3
    assert all(i['agent_id'] == a1 for i in res['items'])


def test_free_text_payload_search(client):
    _seed(client)
    res = _hunt(client, q='powershell')
    assert res['total'] == 1
    assert res['items'][0]['kind'] == 'inference'


def test_combined_filters(client):
    _seed(client)
    res = _hunt(client, kind='inference', min_severity='high', technique='T1059')
    # Only e1 (inference/high/T1059); e4 is medium → filtered by min_severity.
    assert res['total'] == 1
    assert res['items'][0]['severity'] == 'high'


def test_pagination(client):
    _seed(client)
    res = _hunt(client, limit=2, offset=0)
    assert len(res['items']) == 2
    assert res['total'] == 5


def test_malformed_time_returns_422_not_500(client):
    """A garbage `since`/`until` is bad operator input: the ISO fallback's
    `fromisoformat` raises, which must surface as a clean 422 rather than an
    uncaught ValueError 500.
    """
    _seed(client)
    r = client.get('/v1/admin/hunt', params={'since': 'garbage'}, headers=ORG)
    assert r.status_code == 422
    assert r.json() == {'detail': 'invalid_time_format'}

    # And a malformed `until` is treated the same way.
    r2 = client.get('/v1/admin/hunt', params={'until': 'not-a-date'}, headers=ORG)
    assert r2.status_code == 422


def test_valid_time_inputs_still_succeed(client):
    """Valid epoch-int and ISO-8601 inputs keep working after the 422 guard."""
    _seed(client)
    # Epoch-int (as a query string) still parses and filters.
    epoch = _hunt(client, since=2000, until=4000)
    assert epoch['total'] == 3
    # ISO-8601 with a trailing 'Z' still parses.
    iso = _hunt(client, since='1970-01-01T00:00:00Z')
    assert iso['total'] == 5
