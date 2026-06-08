"""Auto-response policy CRUD, matching, and the ingest-time actuator.

Covers the operator CRUD surface, the pure `policy_matches` matcher, and
the `ResponseService` behaviours: disabled no-op, dry-run simulation,
live enqueue, the kill_pid / rate-limit guardrails, payload-pulled
params, and one end-to-end path through `POST /v1/alerts/batch`.
"""

from __future__ import annotations

from types import SimpleNamespace

from apps.backend.app.repositories.response import policy_matches
from apps.backend.app.services.response import AUTO_RESPONSE_ACTOR, _path_is_denied

ORG = {'X-Org-Token': 'test-org-token'}


# --------------------------------------------------------------------------
# Helpers
# --------------------------------------------------------------------------


def _enroll(client, hostname='h1') -> tuple[str, str]:
    r = client.post(
        '/v1/agents/enroll',
        json={'org_token': 'test-org-token', 'hostname': hostname, 'os': 'linux'},
    )
    body = r.json()
    return body['agent_id'], body['api_key']


def _alert(idem: str, **kw) -> dict:
    base = {
        'idempotency_key': idem,
        'kind': 'inference',
        'severity': 'high',
        'label': 1,
        'proba': 0.95,
        'ts': 1715000000,
    }
    base.update(kw)
    return base


def _post_alerts(client, aid, key, alerts):
    return client.post(
        '/v1/alerts/batch',
        json={'alerts': alerts},
        headers={'X-Agent-Id': aid, 'X-API-Key': key},
    )


def _make_policy(**kw) -> SimpleNamespace:
    base = dict(
        id=1,
        org_id=1,
        name='p',
        match_kind=None,
        match_severity=None,
        match_min_proba=None,
        match_driver=None,
        action_kind='probe.processes',
        action_params={},
        params_from_payload={},
        enabled=True,
        dry_run=False,
        rate_limit_per_hour=10,
        ttl_secs=300,
    )
    base.update(kw)
    return SimpleNamespace(**base)


def _audit_actions(client) -> list[str]:
    r = client.get('/v1/admin/audit?limit=500', headers=ORG)
    return [e['action'] for e in r.json()['items']]


# --------------------------------------------------------------------------
# CRUD
# --------------------------------------------------------------------------


def test_crud_happy_path(client):
    _enroll(client)  # provisions the default org so X-Org-Token resolves
    r = client.post(
        '/v1/admin/response-policies',
        json={
            'name': 'kill noisy',
            'match_kind': 'inference',
            'action_kind': 'probe.processes',
        },
        headers=ORG,
    )
    assert r.status_code == 201
    pol = r.json()
    assert pol['enabled'] is False  # default safety
    assert pol['dry_run'] is True
    pid = pol['id']

    listing = client.get('/v1/admin/response-policies', headers=ORG).json()
    assert listing['total'] == 1

    one = client.get(f'/v1/admin/response-policies/{pid}', headers=ORG)
    assert one.status_code == 200
    assert one.json()['name'] == 'kill noisy'

    d = client.delete(f'/v1/admin/response-policies/{pid}', headers=ORG)
    assert d.status_code == 204
    assert client.get(f'/v1/admin/response-policies/{pid}', headers=ORG).status_code == 404

    actions = _audit_actions(client)
    assert 'response_policy.create' in actions
    assert 'response_policy.delete' in actions


def test_create_rejects_no_matcher(client):
    _enroll(client)
    r = client.post(
        '/v1/admin/response-policies',
        json={'name': 'empty', 'action_kind': 'probe.processes'},
        headers=ORG,
    )
    assert r.status_code == 422


def test_create_rejects_bad_action_kind(client):
    _enroll(client)
    r = client.post(
        '/v1/admin/response-policies',
        json={'name': 'bad', 'match_kind': 'inference', 'action_kind': 'shell.run'},
        headers=ORG,
    )
    assert r.status_code == 422


def test_get_missing_404(client):
    _enroll(client)
    assert client.get('/v1/admin/response-policies/999', headers=ORG).status_code == 404
    assert client.delete('/v1/admin/response-policies/999', headers=ORG).status_code == 404


# --------------------------------------------------------------------------
# policy_matches (pure)
# --------------------------------------------------------------------------


def test_policy_matches_kind():
    p = _make_policy(match_kind='inference')
    assert policy_matches(p, kind='inference', severity='high', proba=0.9, payload={})
    assert not policy_matches(p, kind='drift', severity='high', proba=0.9, payload={})


def test_policy_matches_severity():
    p = _make_policy(match_severity='critical')
    assert policy_matches(p, kind='x', severity='critical', proba=None, payload={})
    assert not policy_matches(p, kind='x', severity='high', proba=None, payload={})


def test_policy_matches_min_proba():
    p = _make_policy(match_min_proba=0.8)
    assert policy_matches(p, kind='x', severity='x', proba=0.85, payload={})
    assert not policy_matches(p, kind='x', severity='x', proba=0.5, payload={})
    # Missing proba never clears the bar.
    assert not policy_matches(p, kind='x', severity='x', proba=None, payload={})


def test_policy_matches_driver():
    p = _make_policy(match_driver='cpu')
    by_explain = {'explain': [{'name': 'cpu_spike', 'weight': 0.4}]}
    by_feature = {'features': {'cpu_load': 0.9}}
    assert policy_matches(p, kind='x', severity='x', proba=None, payload=by_explain)
    assert policy_matches(p, kind='x', severity='x', proba=None, payload=by_feature)
    assert not policy_matches(
        p, kind='x', severity='x', proba=None, payload={'features': {'mem': 1}}
    )


def test_policy_matches_driver_ignores_zero_value_feature():
    """A feature key is only a 'driver' when it actually fired (non-zero).

    The inference payload carries every feature key (most 0.0); matching on
    key presence alone would auto-fire on essentially every alert.
    """
    p = _make_policy(match_driver='exec_from_unusual_path')
    fired = {'features': {'exec_from_unusual_path': 2.0, 'proc_count': 300.0}}
    quiet = {'features': {'exec_from_unusual_path': 0.0, 'proc_count': 300.0}}
    assert policy_matches(p, kind='x', severity='x', proba=None, payload=fired)
    assert not policy_matches(p, kind='x', severity='x', proba=None, payload=quiet)


def test_policy_matches_all_must_hold():
    p = _make_policy(match_kind='inference', match_severity='high')
    assert policy_matches(p, kind='inference', severity='high', proba=None, payload={})
    assert not policy_matches(p, kind='inference', severity='low', proba=None, payload={})


# --------------------------------------------------------------------------
# Service behaviours (driven through the ingest API)
# --------------------------------------------------------------------------


def test_disabled_policy_is_noop(client):
    aid, key = _enroll(client)
    # enabled defaults False
    client.post(
        '/v1/admin/response-policies',
        json={'name': 'off', 'match_kind': 'inference', 'action_kind': 'probe.processes'},
        headers=ORG,
    )
    _post_alerts(client, aid, key, [_alert('a')])

    probes = client.get(f'/v1/admin/agents/{aid}/probes', headers=ORG).json()
    assert probes['total'] == 0
    actions = _audit_actions(client)
    assert 'response.simulated' not in actions
    assert 'response.triggered' not in actions


def test_dry_run_simulates_without_enqueue(client):
    aid, key = _enroll(client)
    client.post(
        '/v1/admin/response-policies',
        json={
            'name': 'dry',
            'match_kind': 'inference',
            'action_kind': 'probe.processes',
            'enabled': True,
            'dry_run': True,
        },
        headers=ORG,
    )
    _post_alerts(client, aid, key, [_alert('a')])

    probes = client.get(f'/v1/admin/agents/{aid}/probes', headers=ORG).json()
    assert probes['total'] == 0
    assert 'response.simulated' in _audit_actions(client)


def test_live_enqueues_probe_and_audits(client):
    aid, key = _enroll(client)
    client.post(
        '/v1/admin/response-policies',
        json={
            'name': 'live',
            'match_kind': 'inference',
            'action_kind': 'probe.processes',
            'enabled': True,
            'dry_run': False,
        },
        headers=ORG,
    )
    r = _post_alerts(client, aid, key, [_alert('a')])
    assert r.status_code == 200

    probes = client.get(f'/v1/admin/agents/{aid}/probes', headers=ORG).json()
    assert probes['total'] == 1
    assert probes['items'][0]['kind'] == 'probe.processes'
    assert probes['items'][0]['requested_by'] == AUTO_RESPONSE_ACTOR
    assert 'response.triggered' in _audit_actions(client)


def test_guardrail_kill_pid_too_low(client):
    aid, key = _enroll(client)
    client.post(
        '/v1/admin/response-policies',
        json={
            'name': 'kill',
            'match_kind': 'inference',
            'action_kind': 'action.kill_pid',
            'action_params': {'pid': 1},
            'enabled': True,
            'dry_run': False,
        },
        headers=ORG,
    )
    _post_alerts(client, aid, key, [_alert('a')])

    probes = client.get(f'/v1/admin/agents/{aid}/probes', headers=ORG).json()
    assert probes['total'] == 0
    assert 'response.skipped' in _audit_actions(client)


def test_guardrail_kill_pid_missing(client):
    aid, key = _enroll(client)
    client.post(
        '/v1/admin/response-policies',
        json={
            'name': 'kill',
            'match_kind': 'inference',
            'action_kind': 'action.kill_pid',
            'enabled': True,
            'dry_run': False,
        },
        headers=ORG,
    )
    _post_alerts(client, aid, key, [_alert('a')])
    probes = client.get(f'/v1/admin/agents/{aid}/probes', headers=ORG).json()
    assert probes['total'] == 0
    assert 'response.skipped' in _audit_actions(client)


def test_params_from_payload_pulls_pid(client):
    """A payload-sourced PARAM still resolves for non-destructive probes.

    `params_from_payload` is fine for read-only probes — only the destructive
    `action.kill_pid` refuses a payload-sourced pid (see the guardrail test
    below). Here a benign probe pulls a value from the payload and fires.
    """
    aid, key = _enroll(client)
    client.post(
        '/v1/admin/response-policies',
        json={
            'name': 'probe from payload',
            'match_kind': 'inference',
            'action_kind': 'probe.processes',
            'params_from_payload': {'note': 'features.offending_pid'},
            'enabled': True,
            'dry_run': False,
        },
        headers=ORG,
    )
    _post_alerts(
        client, aid, key,
        [_alert('a', features={'offending_pid': 4242})],
    )

    probes = client.get(f'/v1/admin/agents/{aid}/probes', headers=ORG).json()
    assert probes['total'] == 1
    probe = probes['items'][0]
    assert probe['kind'] == 'probe.processes'
    assert probe['params']['note'] == 4242
    assert 'response.triggered' in _audit_actions(client)


def test_kill_pid_refuses_payload_sourced_pid(client):
    """A compromised agent must not be able to steer an auto-fired kill.

    `alert.payload` is agent-controlled, so a `kill_pid` policy whose pid comes
    from `params_from_payload` is refused — even though the resolved pid is a
    valid int > 1. This mirrors the quarantine path's operator-fixed guard.
    """
    aid, key = _enroll(client)
    client.post(
        '/v1/admin/response-policies',
        json={
            'name': 'kill from payload',
            'match_kind': 'inference',
            'action_kind': 'action.kill_pid',
            'params_from_payload': {'pid': 'features.offending_pid'},
            'enabled': True,
            'dry_run': False,
        },
        headers=ORG,
    )
    _post_alerts(
        client, aid, key,
        [_alert('a', features={'offending_pid': 4242})],
    )

    probes = client.get(f'/v1/admin/agents/{aid}/probes', headers=ORG).json()
    assert probes['total'] == 0
    assert 'response.skipped' in _audit_actions(client)


def test_rate_limit_blocks_after_n(client):
    aid, key = _enroll(client)
    client.post(
        '/v1/admin/response-policies',
        json={
            'name': 'limited',
            'match_kind': 'inference',
            'action_kind': 'probe.processes',
            'enabled': True,
            'dry_run': False,
            'rate_limit_per_hour': 2,
        },
        headers=ORG,
    )
    # Three distinct alerts -> first two fire, third is rate-limited.
    _post_alerts(
        client, aid, key,
        [_alert('a'), _alert('b'), _alert('c')],
    )
    probes = client.get(f'/v1/admin/agents/{aid}/probes', headers=ORG).json()
    assert probes['total'] == 2
    assert 'response.skipped' in _audit_actions(client)


def test_triggered_probe_and_audit_are_atomic(client, db_session, monkeypatch):
    """The live path enqueues a probe and writes its audit row in ONE commit.

    If that commit fails, the probe enqueue must roll back too — a destructive
    action must never go live with no audit trail.
    """
    from apps.backend.app.db.models import Agent, AgentProbe, Alert, ResponsePolicy
    from apps.backend.app.services.response import ResponseService

    # Seed an org (via enroll) and grab its agent.
    aid, _key = _enroll(client)
    agent = db_session.query(Agent).filter(Agent.id == aid).first()

    policy = ResponsePolicy(
        org_id=agent.org_id,
        name='atomic',
        match_kind='inference',
        action_kind='probe.processes',
        action_params={},
        params_from_payload={},
        enabled=True,
        dry_run=False,
        rate_limit_per_hour=10,
        ttl_secs=300,
    )
    alert = Alert(
        org_id=agent.org_id,
        agent_id=agent.id,
        idempotency_key='atomic-1',
        kind='inference',
        severity='high',
        proba=0.95,
        ts=1715000000,
        payload={},
        state='new',
    )
    db_session.add_all([policy, alert])
    db_session.commit()

    from apps.backend.app.db.models import AuditEvent
    from apps.backend.app.repositories.audit import ACTION_RESPONSE_TRIGGERED

    before_probes = db_session.query(AgentProbe).count()

    # Let the FIRST commit succeed and fail the SECOND. The atomic (fixed) path
    # has exactly ONE commit on the triggered path (probe + audit land together)
    # so the second-commit failure never triggers and both rows persist
    # consistently. The OLD two-commit code committed the probe FIRST (call 1,
    # succeeds → probe is live) and then committed the audit row SEPARATELY
    # (call 2, fails) — leaking a live destructive action with no audit trail.
    real_commit = db_session.commit
    calls = {'n': 0}

    def _commit_fail_second():
        calls['n'] += 1
        if calls['n'] >= 2:
            raise RuntimeError('separate audit commit failed')
        return real_commit()

    svc = ResponseService(db_session)
    monkeypatch.setattr(db_session, 'commit', _commit_fail_second)
    try:
        svc._evaluate_one(agent, alert, policy)
    except RuntimeError:
        db_session.rollback()
    finally:
        monkeypatch.setattr(db_session, 'commit', real_commit)

    # Invariant: a triggered probe and its audit row are all-or-nothing. The
    # fixed path lands both (one commit). The buggy path would leave a probe
    # with no `response.triggered` audit row — which this rejects.
    probes_after = db_session.query(AgentProbe).count()
    audit_after = (
        db_session.query(AuditEvent)
        .filter(AuditEvent.action == ACTION_RESPONSE_TRIGGERED)
        .count()
    )
    assert probes_after - before_probes == audit_after  # consistent, no orphan


def test_end_to_end_batch_creates_probe(client):
    """Full path: ingest a matching alert and assert a probe row exists."""
    aid, key = _enroll(client)
    client.post(
        '/v1/admin/response-policies',
        json={
            'name': 'e2e',
            'match_severity': 'high',
            'match_min_proba': 0.9,
            'action_kind': 'probe.connections',
            'enabled': True,
            'dry_run': False,
        },
        headers=ORG,
    )
    r = _post_alerts(client, aid, key, [_alert('e2e', severity='high', proba=0.97)])
    assert r.status_code == 200
    assert r.json()['accepted'] == 1

    probes = client.get(f'/v1/admin/agents/{aid}/probes', headers=ORG).json()
    assert probes['total'] == 1
    assert probes['items'][0]['kind'] == 'probe.connections'
    assert probes['items'][0]['requested_by'] == 'auto-response'


def test_quarantine_rejects_payload_sourced_path(client):
    """Finding 6a: a quarantine `path` pulled from the agent-controlled alert
    payload is refused — the path must be an operator-fixed literal."""
    aid, key = _enroll(client)
    client.post(
        '/v1/admin/response-policies',
        json={
            'name': 'quarantine from payload',
            'match_kind': 'inference',
            'action_kind': 'action.quarantine_file',
            'params_from_payload': {'path': 'features.bad_path'},
            'enabled': True,
            'dry_run': False,
        },
        headers=ORG,
    )
    _post_alerts(client, aid, key, [_alert('a', features={'bad_path': '/tmp/x'})])
    probes = client.get(f'/v1/admin/agents/{aid}/probes', headers=ORG).json()
    assert probes['total'] == 0
    assert 'response.skipped' in _audit_actions(client)


def test_quarantine_rejects_system_path_literal(client):
    """Finding 6a: a quarantine `path` literal pointing at a protected system
    location is refused even when operator-fixed."""
    aid, key = _enroll(client)
    client.post(
        '/v1/admin/response-policies',
        json={
            'name': 'quarantine system path',
            'match_kind': 'inference',
            'action_kind': 'action.quarantine_file',
            'action_params': {'path': '/etc/passwd'},
            'enabled': True,
            'dry_run': False,
        },
        headers=ORG,
    )
    _post_alerts(client, aid, key, [_alert('a')])
    probes = client.get(f'/v1/admin/agents/{aid}/probes', headers=ORG).json()
    assert probes['total'] == 0
    assert 'response.skipped' in _audit_actions(client)


def test_path_is_denied_collapses_dotdot_traversal():
    """`..` traversal that resolves into a protected location is denied.

    A literal like `/tmp/../etc/passwd` would slip past a naive prefix check
    (prefix `/tmp`) but resolves to `/etc/passwd`. We normpath first, so the
    traversal is denied. A path that climbs above its root (residual `..`) is
    denied outright too.
    """
    # Resolves into a protected location.
    assert _path_is_denied('/tmp/../etc/passwd') is True
    assert _path_is_denied('/tmp/../../bin/sh') is True
    assert _path_is_denied('/opt/app/../../usr/lib/x') is True
    # Windows-style separators normalize too.
    assert _path_is_denied('c:\\temp\\..\\windows\\system32') is True
    # Residual `..` (climbs above root) is denied.
    assert _path_is_denied('../etc/passwd') is True
    assert _path_is_denied('..') is True
    # A genuinely safe path that merely *contains* a collapsed `.` is allowed.
    assert _path_is_denied('/tmp/./quarantine/sample.bin') is False
    assert _path_is_denied('/tmp/sub/../quarantine/x') is False
    assert _path_is_denied('/opt/app/x') is False


def test_quarantine_rejects_dotdot_traversal_literal(client):
    """An operator-fixed quarantine literal using `..` to escape into a
    protected location is refused end-to-end."""
    aid, key = _enroll(client)
    client.post(
        '/v1/admin/response-policies',
        json={
            'name': 'quarantine traversal',
            'match_kind': 'inference',
            'action_kind': 'action.quarantine_file',
            'action_params': {'path': '/tmp/../etc/passwd'},
            'enabled': True,
            'dry_run': False,
        },
        headers=ORG,
    )
    _post_alerts(client, aid, key, [_alert('a')])
    probes = client.get(f'/v1/admin/agents/{aid}/probes', headers=ORG).json()
    assert probes['total'] == 0
    assert 'response.skipped' in _audit_actions(client)


def test_quarantine_allows_operator_literal_safe_path(client):
    """A safe operator-fixed quarantine literal still fires."""
    aid, key = _enroll(client)
    client.post(
        '/v1/admin/response-policies',
        json={
            'name': 'quarantine safe',
            'match_kind': 'inference',
            'action_kind': 'action.quarantine_file',
            'action_params': {'path': '/tmp/quarantine/sample.bin'},
            'enabled': True,
            'dry_run': False,
        },
        headers=ORG,
    )
    _post_alerts(client, aid, key, [_alert('a')])
    probes = client.get(f'/v1/admin/agents/{aid}/probes', headers=ORG).json()
    assert probes['total'] == 1
    assert probes['items'][0]['kind'] == 'action.quarantine_file'
