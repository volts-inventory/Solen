"""End-to-end enrollment + heartbeat flows against an in-memory SQLite backend."""

from __future__ import annotations


def test_enroll_with_invalid_org_token_returns_401(client):
    r = client.post(
        '/v1/agents/enroll',
        json={'org_token': 'wrong-token', 'hostname': 'h1', 'os': 'linux'},
    )
    assert r.status_code == 401
    assert r.json() == {'detail': 'invalid_org_token'}


def test_enroll_with_default_org_token_succeeds(client):
    r = client.post(
        '/v1/agents/enroll',
        json={'org_token': 'test-org-token', 'hostname': 'h1', 'os': 'linux'},
    )
    assert r.status_code == 200
    body = r.json()
    assert 'agent_id' in body and len(body['agent_id']) > 0
    assert 'api_key' in body and len(body['api_key']) >= 32  # 256 bits hex
    # Bootstrap policy when no policies are seeded: stable shape (rules
    # is a dict, version is `v0`) so the agent's decoder doesn't have to
    # branch on whether an org has policies yet.
    assert body['policy'] == {'version': 'v0', 'rules': {}}


def test_api_key_is_NEVER_persisted_in_plaintext(client, db_session):
    r = client.post(
        '/v1/agents/enroll',
        json={'org_token': 'test-org-token', 'hostname': 'h1', 'os': 'linux'},
    )
    api_key = r.json()['api_key']

    # Inspect the row directly: api_key_hash should be an argon2 hash, NOT the
    # plaintext we just received. There must be no `api_key` column at all.
    from apps.backend.app.db.models import Agent
    agents = db_session.query(Agent).all()
    assert len(agents) == 1
    assert agents[0].api_key_hash.startswith('$argon2')
    assert api_key not in agents[0].api_key_hash
    # The model object should not even have a plaintext attribute.
    assert not hasattr(agents[0], 'api_key')


def test_enroll_oversized_hostname_is_422_not_500(client):
    # `agents.hostname` is String(255); oversized input must be a clean 422
    # (schema validation) rather than a Postgres DataError/500 at insert.
    r = client.post(
        '/v1/agents/enroll',
        json={'org_token': 'test-org-token', 'hostname': 'h' * 256, 'os': 'linux'},
    )
    assert r.status_code == 422


def test_enroll_oversized_os_is_422(client):
    # `agents.os` is String(100).
    r = client.post(
        '/v1/agents/enroll',
        json={'org_token': 'test-org-token', 'hostname': 'h1', 'os': 'x' * 101},
    )
    assert r.status_code == 422


def test_heartbeat_oversized_policy_version_is_422(client):
    # `agents.policy_version` is String(64).
    r = client.post(
        '/v1/agents/enroll',
        json={'org_token': 'test-org-token', 'hostname': 'h1', 'os': 'linux'},
    )
    body = r.json()
    hb = client.post(
        f"/v1/agents/{body['agent_id']}/heartbeat",
        json={'uptime': 1, 'policy_version': 'v' * 65},
        headers={'X-API-Key': body['api_key']},
    )
    assert hb.status_code == 422


def test_heartbeat_with_valid_api_key_returns_ok(client):
    r = client.post(
        '/v1/agents/enroll',
        json={'org_token': 'test-org-token', 'hostname': 'h1', 'os': 'linux'},
    )
    body = r.json()
    agent_id = body['agent_id']
    api_key = body['api_key']

    hb = client.post(
        f'/v1/agents/{agent_id}/heartbeat',
        json={'uptime': 100, 'version': '0.1.0'},
        headers={'X-API-Key': api_key},
    )
    assert hb.status_code == 200
    body = hb.json()
    # The heartbeat now also reports the active policy version so agents
    # can short-circuit polling. With no policies seeded it is None.
    assert body['status'] == 'ok'
    assert body['policy_version'] is None


def test_heartbeat_with_wrong_api_key_returns_403(client):
    r = client.post(
        '/v1/agents/enroll',
        json={'org_token': 'test-org-token', 'hostname': 'h1', 'os': 'linux'},
    )
    agent_id = r.json()['agent_id']

    hb = client.post(
        f'/v1/agents/{agent_id}/heartbeat',
        json={'uptime': 100, 'version': '0.1.0'},
        headers={'X-API-Key': 'definitely-not-the-real-key'},
    )
    assert hb.status_code == 403
    assert hb.json() == {'detail': 'invalid_api_key'}


def test_heartbeat_without_api_key_header_returns_401(client):
    r = client.post(
        '/v1/agents/enroll',
        json={'org_token': 'test-org-token', 'hostname': 'h1', 'os': 'linux'},
    )
    agent_id = r.json()['agent_id']

    hb = client.post(
        f'/v1/agents/{agent_id}/heartbeat',
        json={'uptime': 100, 'version': '0.1.0'},
    )
    assert hb.status_code == 401
    assert hb.json() == {'detail': 'missing_api_key'}


def test_heartbeat_to_unknown_agent_returns_403(client):
    hb = client.post(
        '/v1/agents/00000000-0000-0000-0000-000000000000/heartbeat',
        json={'uptime': 100, 'version': '0.1.0'},
        headers={'X-API-Key': 'whatever'},
    )
    assert hb.status_code == 403


def test_heartbeat_unknown_agent_runs_argon2_to_avoid_timing_oracle(client):
    """Critic-driven regression: unknown agent_id used to skip the argon2
    verify entirely, so its response was ~25× faster than a known agent_id
    with a wrong key. That let an attacker enumerate valid agent_ids over the
    wire by measuring response times.

    This test verifies the response times are within the same order of
    magnitude. We use a generous 0.5x lower bound (i.e., unknown id must
    take at least HALF the time of a known id with wrong key) — enough to
    catch the pre-fix 25x gap without being flaky on a slow CI runner.
    """
    import time

    # Enroll once so we have a known agent_id with a hashed key.
    r = client.post(
        '/v1/agents/enroll',
        json={'org_token': 'test-org-token', 'hostname': 'h1', 'os': 'linux'},
    )
    known_id = r.json()['agent_id']

    # Warm up: prime _DUMMY_HASH so the first unknown-agent call doesn't pay
    # the one-time hash cost separately.
    client.post(
        '/v1/agents/00000000-0000-0000-0000-000000000001/heartbeat',
        json={'uptime': 1, 'version': '1'},
        headers={'X-API-Key': 'wrong-key'},
    )

    t0 = time.perf_counter()
    client.post(
        f'/v1/agents/{known_id}/heartbeat',
        json={'uptime': 1, 'version': '1'},
        headers={'X-API-Key': 'wrong-key'},
    )
    known_elapsed = time.perf_counter() - t0

    t0 = time.perf_counter()
    client.post(
        '/v1/agents/00000000-0000-0000-0000-000000000000/heartbeat',
        json={'uptime': 1, 'version': '1'},
        headers={'X-API-Key': 'wrong-key'},
    )
    unknown_elapsed = time.perf_counter() - t0

    ratio = unknown_elapsed / max(known_elapsed, 1e-9)
    assert ratio >= 0.5, (
        f'Timing oracle regression: unknown_id heartbeat is {ratio:.2f}x '
        f'the duration of known_id heartbeat (known={known_elapsed*1000:.1f}ms, '
        f'unknown={unknown_elapsed*1000:.1f}ms)'
    )
