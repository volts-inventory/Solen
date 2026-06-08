"""Backend IOC-feed sync.

Mirrors `runtime/policy.py`: once per inference tick the agent polls
`GET /v1/agents/{id}/iocs` and caches the threat-intel feed locally. Backend
ETags keep it cheap — the cached ETag rides in `If-None-Match` and the server
answers 304 (no body) when nothing changed.

On a 200 the body is written verbatim to `~/.solen/iocs.json` — exactly the path
and shape `collect.ioc.load_iocs()` reads — and the new ETag is persisted to a
sidecar cache file under the state dir so a fresh process resumes where the last
left off.

Best-effort and silent on the unhappy paths: no backend configured or the agent
not enrolled is a clean no-op; network / decode errors are logged and never
raised, so the inference loop is unaffected by a control-plane outage.
"""

from __future__ import annotations

import hashlib
import json
import os
from typing import Any
from urllib.parse import urlparse

import requests

from ..collect import ioc as ioc_module
from . import enroll as enroll_module
from . import log
from .paths import solen_home, state_dir

POLL_TIMEOUT_SECS = 3
ETAG_FILENAME = 'iocs_etag.json'

# Bound the control-plane response so a malicious/buggy backend can't drive the
# agent into memory exhaustion with an unbounded body. Generous for a real IOC
# feed (hashes/ips/domains), tiny relative to host RAM.
_MAX_RESPONSE_BYTES = 16 * 1024 * 1024
# Element-count ceilings per indicator list — a second bound on top of the byte
# cap so a body of millions of tiny tokens still can't blow the cache/matcher.
_MAX_INDICATORS_PER_LIST = 200_000


def _read_bounded(resp: requests.Response, max_bytes: int) -> bytes | None:
    """Stream the response body, refusing to buffer more than `max_bytes`.

    Returns the raw bytes, or None if the body exceeds the cap (the caller
    treats that as a failed sync rather than installing a partial/huge feed).
    """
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


def _validate_feed_shape(body: Any) -> bool:
    """Validate the top-level shape and element counts before we persist.

    A dict with optional `sha256`/`ips`/`domains` lists, each within the count
    ceiling. Rejects anything else so a malformed/oversized control-plane body
    can't reach the matcher's cache file.
    """
    if not isinstance(body, dict):
        return False
    for key in ('sha256', 'ips', 'domains'):
        val = body.get(key)
        if val is None:
            continue
        if not isinstance(val, list):
            return False
        if len(val) > _MAX_INDICATORS_PER_LIST:
            return False
    # The optional `enforce` subset (operator-promoted indicators) drives
    # SYNCHRONOUS exec BLOCKING via collect.ioc.load_iocs in the fanotify hot
    # path, so its `sha256` list MUST be bounded by the same ceiling as the
    # detection lists — otherwise a malformed/oversized control-plane body slips
    # an unbounded list straight into the prevention blocklist.
    enforce = body.get('enforce')
    if enforce is not None:
        if not isinstance(enforce, dict):
            return False
        enforce_sha = enforce.get('sha256')
        if enforce_sha is not None:
            if not isinstance(enforce_sha, list):
                return False
            if len(enforce_sha) > _MAX_INDICATORS_PER_LIST:
                return False
    return True


def _is_local_host(host: str | None) -> bool:
    """Loopback hosts are exempt from the https requirement (a local backend
    isn't on the wire). Mirrors telemetry.py `_is_local_host`."""
    if not host:
        return False
    h = host.lower()
    if h in ('localhost', '127.0.0.1', '::1'):
        return True
    return h.startswith('127.')


def _iocs_path() -> str:
    # The exact file `collect.ioc.load_iocs()` reads.
    return os.path.join(solen_home(), 'iocs.json')


def _etag_path() -> str:
    return os.path.join(state_dir(), ETAG_FILENAME)


def _load_cached_etag() -> str | None:
    path = _etag_path()
    if not os.path.isfile(path):
        return None
    try:
        with open(path) as f:
            data = json.load(f)
    except (OSError, json.JSONDecodeError):
        return None
    if isinstance(data, dict):
        etag = data.get('etag')
        if isinstance(etag, str) and etag:
            return etag
    return None


def _save_cached_etag(etag: str | None) -> None:
    if not etag:
        return
    path = _etag_path()
    tmp = path + '.tmp'
    try:
        if os.name == 'posix' and not os.path.isfile(tmp):
            fd = os.open(tmp, os.O_CREAT | os.O_WRONLY | os.O_TRUNC, 0o600)
            os.close(fd)
        with open(tmp, 'w') as f:
            json.dump({'etag': etag}, f)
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
        log.log_error('ioc_etag_write_error', {'error': str(e)})


def _save_iocs(body: dict[str, Any]) -> None:
    """Write the feed to `~/.solen/iocs.json` atomically (write-tmp, rename)."""
    path = _iocs_path()
    tmp = path + '.tmp'
    try:
        if os.name == 'posix' and not os.path.isfile(tmp):
            fd = os.open(tmp, os.O_CREAT | os.O_WRONLY | os.O_TRUNC, 0o600)
            os.close(fd)
        with open(tmp, 'w', encoding='utf-8') as f:
            json.dump(body, f)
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
        log.log_error('ioc_cache_write_error', {'error': str(e)})


def sync_iocs(backend_url: str | None = None) -> bool:
    """Sync the IOC feed from the backend. Returns True if the cache changed.

    Best-effort: not enrolled / no backend → no-op (`False`); 304 → no-op;
    any network or decode error is logged, never raised.
    """
    ident = enroll_module.load_identity()
    if not ident:
        return False

    backend = backend_url or os.environ.get('SOLEN_BACKEND_URL')
    if not backend:
        return False

    # Never put the agent API key on the wire in cleartext: require https for a
    # non-loopback backend (mirrors telemetry.py `_export_backend`). Refuse the
    # sync outright rather than leak the credential over plain http. https also
    # closes the on-path tamper vector, so the served-digest verification below
    # is now advisory/best-effort rather than the primary integrity control.
    parsed = urlparse(backend)
    if parsed.scheme != 'https' and not _is_local_host(parsed.hostname):
        log.log_error(
            'ioc_sync_insecure',
            {'backend': backend, 'scheme': parsed.scheme},
        )
        return False

    url = backend.rstrip('/') + f'/v1/agents/{ident["agent_id"]}/iocs'
    headers = {'X-API-Key': ident['api_key'], 'X-Agent-Id': ident['agent_id']}
    etag = _load_cached_etag()
    if etag:
        headers['If-None-Match'] = etag

    try:
        resp = requests.get(
            url, headers=headers, timeout=POLL_TIMEOUT_SECS, stream=True
        )
    except requests.RequestException as e:
        log.log_error('ioc_sync_request_error', {'error': str(e)})
        return False

    if resp.status_code == 304:
        return False
    if resp.status_code // 100 != 2:
        log.log_error(
            'ioc_sync_failed',
            {'status': resp.status_code, 'body': resp.text[:300]},
        )
        return False

    # Bound the body before buffering it: an unbounded control-plane response
    # is a memory/DoS vector.
    try:
        raw = _read_bounded(resp, _MAX_RESPONSE_BYTES)
    except requests.RequestException as e:
        log.log_error('ioc_sync_request_error', {'error': str(e)})
        return False
    if raw is None:
        log.log_error('ioc_sync_too_large', {'max_bytes': _MAX_RESPONSE_BYTES})
        return False

    # If the server advertised a content hash, verify it against the received
    # bytes before installing — catches a truncated feed. NOTE: this is now
    # advisory; https (enforced above) is what closes the on-path tamper vector,
    # since a man-in-the-middle could rewrite both the body and its digest.
    advertised = (
        resp.headers.get('X-Content-SHA256')
        or resp.headers.get('Digest')
        or ''
    ).strip().lower()
    if advertised.startswith('sha-256='):
        advertised = advertised[len('sha-256='):].strip()
    if advertised:
        actual = hashlib.sha256(raw).hexdigest()
        if actual != advertised:
            log.log_error(
                'ioc_sync_checksum_mismatch',
                {'expected': advertised, 'actual': actual},
            )
            return False

    try:
        body = json.loads(raw)
    except ValueError as e:
        log.log_error('ioc_sync_decode_error', {'error': str(e)})
        return False
    if not _validate_feed_shape(body):
        log.log_error('ioc_sync_bad_shape', {'body': str(body)[:200]})
        return False

    _save_iocs(body)
    _save_cached_etag(resp.headers.get('ETag'))
    log.log_event(
        {
            'event': 'ioc_sync_updated',
            'sha256': len(body.get('sha256') or []) if isinstance(body.get('sha256'), list) else 0,
            'ips': len(body.get('ips') or []) if isinstance(body.get('ips'), list) else 0,
            'domains': len(body.get('domains') or []) if isinstance(body.get('domains'), list) else 0,
        }
    )
    return True


# Re-export so callers/tests can reach the path the matcher reads through one
# module without importing two.
load_iocs = ioc_module.load_iocs

__all__ = ['sync_iocs', 'load_iocs']
