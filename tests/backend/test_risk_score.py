"""Per-agent risk score.

The agents listing endpoint computes a severity-weighted rolling score
over open alerts and tags every row with a band (cold / warm / hot).
Critical alerts dominate; resolved alerts don't contribute.
"""

from __future__ import annotations

import datetime as dt


def test_risk_weights_cover_every_severity():
    # The risk weights must stay in lockstep with the severity vocabulary in
    # core.severity (the single source of truth) so a newly-added severity
    # fails loudly at import instead of silently scoring at the default weight.
    from apps.backend.app.core.severity import SEVERITY_RANK
    from apps.backend.app.services.risk import SEVERITY_WEIGHTS

    assert set(SEVERITY_WEIGHTS) == set(SEVERITY_RANK)


def _enroll(client, hostname='h1') -> tuple[str, str]:
    r = client.post(
        '/v1/agents/enroll',
        json={'org_token': 'test-org-token', 'hostname': hostname, 'os': 'linux'},
    )
    body = r.json()
    return body['agent_id'], body['api_key']


def _post(client, aid, key, idem, severity='high', state=None):
    payload = {
        'idempotency_key': idem,
        'kind': 'inference',
        'severity': severity,
        'ts': 1,
    }
    r = client.post(
        '/v1/alerts/batch',
        json={'alerts': [payload]},
        headers={'X-Agent-Id': aid, 'X-API-Key': key},
    )
    alert_id = r.json()['ids'][0]
    if state is not None:
        client.patch(
            f'/v1/admin/alerts/{alert_id}/state',
            json={'state': state},
            headers={'X-Org-Token': 'test-org-token'},
        )
    return alert_id


def test_listing_returns_risk_score_per_agent(client):
    aid_quiet, _ = _enroll(client, hostname='quiet')
    aid_noisy, key_noisy = _enroll(client, hostname='noisy')

    for i in range(3):
        _post(client, aid_noisy, key_noisy, f'n{i}', severity='critical')

    r = client.get('/v1/agents', headers={'X-Org-Token': 'test-org-token'})
    by_id = {a['id']: a for a in r.json()['items']}
    assert by_id[aid_noisy]['risk_score'] > 0
    assert by_id[aid_noisy]['risk_band'] == 'hot'
    assert (by_id[aid_quiet]['risk_score'] or 0) == 0
    assert by_id[aid_quiet]['risk_band'] == 'cold'


def test_resolved_alerts_do_not_contribute(client):
    aid, key = _enroll(client)
    _post(client, aid, key, 'a1', severity='critical', state='resolved')

    r = client.get('/v1/agents', headers={'X-Org-Token': 'test-org-token'})
    item = next(a for a in r.json()['items'] if a['id'] == aid)
    assert (item['risk_score'] or 0) == 0


def test_score_uses_severity_weights(client, db_session):
    from apps.backend.app.services.risk import compute_agent_risk_scores

    aid, key = _enroll(client)
    _post(client, aid, key, 'a1', severity='low')

    scores = compute_agent_risk_scores(
        db_session,
        org_id=1,
        now=dt.datetime.now(dt.UTC).replace(tzinfo=None),
    )
    # `low` weight is 1.0, decay close to 1 for a just-received alert.
    assert 0.5 < scores.get(aid, 0) <= 1.0
