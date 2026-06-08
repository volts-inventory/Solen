"""Tests for the CSV export of filtered alerts."""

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


def test_csv_requires_org_token(client):
    r = client.get('/v1/admin/alerts.csv')
    assert r.status_code == 401


def test_csv_emits_header_and_rows(client):
    aid, key = _enroll(client)
    client.post(
        '/v1/alerts/batch',
        json={'alerts': [_alert('a', severity='high'), _alert('b', severity='low')]},
        headers={'X-Agent-Id': aid, 'X-API-Key': key},
    )
    r = client.get('/v1/admin/alerts.csv', headers={'X-Org-Token': 'test-org-token'})
    assert r.status_code == 200
    assert r.headers['content-type'].startswith('text/csv')
    assert 'attachment;' in r.headers['content-disposition']
    body = r.text
    lines = body.strip().splitlines()
    header = lines[0].split(',')
    idem_idx = header.index('idempotency_key')
    keys = {line.split(',')[idem_idx] for line in lines[1:]}
    assert keys == {'a', 'b'}


def test_csv_neutralizes_formula_injection(client):
    """Agent-controlled string fields (e.g. `kind`) that begin with a CSV
    formula trigger char must be neutralized with a leading single quote so a
    spreadsheet can't auto-execute them on open."""
    aid, key = _enroll(client)
    payload = '=HYPERLINK("https://evil.example","click")'
    client.post(
        '/v1/alerts/batch',
        json={'alerts': [_alert('inj', kind=payload)]},
        headers={'X-Agent-Id': aid, 'X-API-Key': key},
    )
    r = client.get('/v1/admin/alerts.csv', headers={'X-Org-Token': 'test-org-token'})
    assert r.status_code == 200

    import csv as _csv
    import io as _io

    rows = list(_csv.reader(_io.StringIO(r.text)))
    header = rows[0]
    kind_idx = header.index('kind')
    data_rows = rows[1:]
    assert len(data_rows) == 1
    cell = data_rows[0][kind_idx]
    # Neutralized: prefixed with a single quote, original value preserved after.
    assert cell == "'" + payload
    assert not cell.startswith('=')


def test_csv_filters_apply(client):
    aid, key = _enroll(client)
    client.post(
        '/v1/alerts/batch',
        json={
            'alerts': [
                _alert('a', severity='high'),
                _alert('b', severity='low'),
                _alert('c', severity='high'),
            ]
        },
        headers={'X-Agent-Id': aid, 'X-API-Key': key},
    )
    r = client.get(
        '/v1/admin/alerts.csv?severity=high',
        headers={'X-Org-Token': 'test-org-token'},
    )
    body = r.text
    lines = body.strip().splitlines()
    header = lines[0].split(',')
    sev_idx = header.index('severity')
    rows = lines[1:]
    assert len(rows) == 2
    assert all(row.split(',')[sev_idx] == 'high' for row in rows)
