"""Backend enrollment and heartbeat for the Solen agent.

Extracted from `cli.py` so the CLI module stays small and these flows can be
tested in isolation. All network errors are swallowed and routed through
`log.log_error` — the agent must never crash because the backend is down.
"""

from __future__ import annotations

import json
import os
import platform
import time
from typing import Any

import requests

from . import log
from .paths import state_dir

DEFAULT_BACKEND_URL = 'http://127.0.0.1:8000'
ENROLL_TIMEOUT_SECS = 5
HEARTBEAT_TIMEOUT_SECS = 3
IDENTITY_FILENAME = 'agent_identity.json'


def _identity_path() -> str:
    return os.path.join(state_dir(), IDENTITY_FILENAME)


def load_identity() -> dict[str, str] | None:
    path = _identity_path()
    if not os.path.isfile(path):
        return None
    try:
        with open(path) as f:
            data = json.load(f)
    except (OSError, json.JSONDecodeError) as e:
        log.log_error('identity_read_error', {'error': str(e)})
        return None
    if not data.get('agent_id') or not data.get('api_key'):
        return None
    return data


def _save_identity(agent_id: str, api_key: str) -> None:
    """Persist the enrollment identity (which contains the API key).

    The file is created with mode 0600 up front via `os.open` rather than
    being created under the process umask and chmod'd afterwards — the
    latter leaves a TOCTOU window where the API key is world-readable on
    shared hosts. Matches the disk_queue / ioc_sync / policy writers.
    """
    path = _identity_path()
    payload = json.dumps({'agent_id': agent_id, 'api_key': api_key})
    if os.name == 'posix':
        fd = os.open(path, os.O_CREAT | os.O_WRONLY | os.O_TRUNC, 0o600)
        with os.fdopen(fd, 'w') as f:
            f.write(payload)
        # Tighten in case the file pre-existed under a looser mode.
        try:
            os.chmod(path, 0o600)
        except OSError:
            pass
    else:
        with open(path, 'w') as f:
            f.write(payload)


def enroll(
    backend_url: str | None = None,
    org_token: str | None = None,
) -> dict[str, Any]:
    """POST /v1/agents/enroll. Returns a dict with `enrolled`, `agent_id`, or `error`."""
    backend = backend_url or os.environ.get('SOLEN_BACKEND_URL', DEFAULT_BACKEND_URL)
    token = org_token or os.environ.get('SOLEN_ORG_TOKEN')
    if not token:
        return {'error': 'missing_org_token'}

    body = {
        'org_token': token,
        'hostname': platform.node(),
        'os': platform.platform(),
    }
    url = backend.rstrip('/') + '/v1/agents/enroll'

    try:
        r = requests.post(url, json=body, timeout=ENROLL_TIMEOUT_SECS)
    except requests.RequestException as e:
        log.log_error('enroll_request_error', {'error': str(e)})
        return {'error': 'enroll_request_error', 'message': str(e)}

    if r.status_code // 100 != 2:
        log.log_error(
            'enroll_failed',
            {'status': r.status_code, 'body': r.text[:500]},
        )
        return {'error': 'enroll_failed', 'status': r.status_code, 'body': r.text}

    try:
        data = r.json()
    except ValueError as e:
        log.log_error('enroll_decode_error', {'error': str(e)})
        return {'error': 'enroll_decode_error'}

    agent_id = data.get('agent_id')
    api_key = data.get('api_key')
    if not agent_id or not api_key:
        return {'error': 'enroll_missing_fields'}

    _save_identity(agent_id, api_key)
    log.log_event({'event': 'enrolled', 'agent_id': agent_id})
    return {'enrolled': True, 'agent_id': agent_id}


def send_heartbeat(
    backend_url: str,
    agent_id: str,
    api_key: str,
    version: str,
) -> bool:
    """POST /v1/agents/{id}/heartbeat. Returns True on 2xx, False otherwise.

    Failures are logged but never raised.
    """
    url = backend_url.rstrip('/') + f'/v1/agents/{agent_id}/heartbeat'
    headers = {'X-API-Key': api_key}
    payload = {'uptime': int(time.time()), 'version': version}
    try:
        r = requests.post(url, json=payload, headers=headers, timeout=HEARTBEAT_TIMEOUT_SECS)
    except requests.RequestException as e:
        log.log_error('heartbeat_request_error', {'error': str(e)})
        return False
    return r.status_code // 100 == 2


def heartbeat_if_enrolled(version: str) -> bool:
    """Best-effort heartbeat using the saved identity; no-op if not enrolled."""
    backend = os.environ.get('SOLEN_BACKEND_URL')
    if not backend:
        return False
    ident = load_identity()
    if not ident:
        return False
    return send_heartbeat(backend, ident['agent_id'], ident['api_key'], version)
