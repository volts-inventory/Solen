"""Backend policy polling.

The agent polls `GET /v1/agents/{id}/policy` once per inference tick.
Backend ETags make this cheap: we send the cached version in
`If-None-Match` and the server returns 304 with no body when nothing
has changed. The cached policy is persisted to
`~/.solen/state/policy.json` so a fresh agent process picks up where
the last one left off.

This module never raises — every failure is routed through `log_error`
so the inference loop is unaffected by control-plane outages. The
agent always has *some* policy: either the cached one, the bootstrap
`v0` shape, or whatever the server returns.
"""

from __future__ import annotations

import json
import os
from typing import Any

import requests

from . import enroll as enroll_module
from . import log
from .paths import state_dir

POLL_TIMEOUT_SECS = 3
POLICY_FILENAME = 'policy.json'
BOOTSTRAP = {'version': 'v0', 'rules': {}}

# Bound the control-plane response so a malicious/buggy backend can't drive the
# agent into memory exhaustion with an unbounded body (Finding 9).
_MAX_RESPONSE_BYTES = 4 * 1024 * 1024


def _read_bounded(resp: requests.Response, max_bytes: int) -> bytes | None:
    """Stream the body, refusing to buffer more than `max_bytes`. None if over."""
    total = 0
    chunks: list[bytes] = []
    for chunk in resp.iter_content(chunk_size=65536):
        if not chunk:
            continue
        total += len(chunk)
        if total > max_bytes:
            return None
        chunks.append(chunk)
    return b''.join(chunks)


def _policy_path() -> str:
    return os.path.join(state_dir(), POLICY_FILENAME)


def load_cached_policy() -> dict[str, Any]:
    """Return the cached policy, or the bootstrap shape when nothing has
    been cached yet."""
    path = _policy_path()
    if not os.path.isfile(path):
        return dict(BOOTSTRAP)
    try:
        with open(path) as f:
            data = json.load(f)
    except (OSError, json.JSONDecodeError) as e:
        log.log_error('policy_cache_read_error', {'error': str(e)})
        return dict(BOOTSTRAP)
    if not isinstance(data, dict) or 'version' not in data:
        return dict(BOOTSTRAP)
    return data


def _has_cached_policy_file() -> bool:
    return os.path.isfile(_policy_path())


def _save_cached_policy(policy: dict[str, Any]) -> None:
    """Write the policy atomically: write to `policy.json.tmp`, fsync,
    rename. A concurrent reader can never observe a half-written file.
    """
    path = _policy_path()
    tmp = path + '.tmp'
    try:
        # Pre-create with 0o600 to avoid a TOCTOU window where the
        # default-umask file briefly exists with looser perms.
        if os.name == 'posix' and not os.path.isfile(tmp):
            fd = os.open(tmp, os.O_CREAT | os.O_WRONLY | os.O_TRUNC, 0o600)
            os.close(fd)
        with open(tmp, 'w') as f:
            json.dump(policy, f)
            f.flush()
            try:
                os.fsync(f.fileno())
            except OSError:
                pass
        os.replace(tmp, path)
        if os.name == 'posix':
            try:
                os.chmod(path, 0o600)
            except OSError:
                pass
    except OSError as e:
        log.log_error('policy_cache_write_error', {'error': str(e)})


def fetch_policy(backend_url: str | None = None) -> dict[str, Any]:
    """Fetch the active policy for this agent. Returns the cached value
    on any error so the inference loop always has a policy to consult.

    The function is best-effort: if the agent isn't enrolled yet, or
    the backend is unreachable, we return the cached value (or the
    bootstrap shape) without raising.
    """
    cached = load_cached_policy()
    ident = enroll_module.load_identity()
    if not ident:
        return cached

    backend = backend_url or os.environ.get('SOLEN_BACKEND_URL') or 'http://127.0.0.1:8000'
    url = backend.rstrip('/') + f'/v1/agents/{ident["agent_id"]}/policy'
    headers = {'X-API-Key': ident['api_key']}
    # Only send If-None-Match when we have a real cached policy on disk.
    # The bootstrap shape (`v0`, no file) must not short-circuit the
    # server response; if the org's active policy literally has version
    # `v0`, the agent would otherwise never learn its rules.
    if _has_cached_policy_file() and cached.get('version'):
        headers['If-None-Match'] = f'"{cached["version"]}"'

    try:
        resp = requests.get(
            url, headers=headers, timeout=POLL_TIMEOUT_SECS, stream=True
        )
    except requests.RequestException as e:
        log.log_error('policy_fetch_request_error', {'error': str(e)})
        return cached

    if resp.status_code == 304:
        return cached
    if resp.status_code // 100 != 2:
        log.log_error(
            'policy_fetch_failed',
            {'status': resp.status_code, 'body': resp.text[:300]},
        )
        return cached

    # Bound the body before buffering: an unbounded response is a memory/DoS
    # vector driven from the control plane.
    try:
        raw = _read_bounded(resp, _MAX_RESPONSE_BYTES)
    except requests.RequestException as e:
        log.log_error('policy_fetch_request_error', {'error': str(e)})
        return cached
    if raw is None:
        log.log_error('policy_fetch_too_large', {'max_bytes': _MAX_RESPONSE_BYTES})
        return cached

    try:
        data = json.loads(raw)
    except ValueError as e:
        log.log_error('policy_fetch_decode_error', {'error': str(e)})
        return cached
    if not isinstance(data, dict) or 'version' not in data:
        log.log_error('policy_fetch_bad_shape', {'body': str(data)[:200]})
        return cached

    _save_cached_policy(data)
    return data
