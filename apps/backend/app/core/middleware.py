"""HTTP middleware: request IDs + a light in-process rate limiter.

We intentionally avoid pulling in `slowapi` or Redis just for throttling —
the deployment is single-process by default (uvicorn behind a load balancer
that already does coarse rate limiting). A token bucket in memory is enough
to dampen brute-force enrollment guesses and asymmetric argon2-DoS on the
agent-auth routes; ops can swap this for slowapi later with no API change
because the limiter logic lives behind a single decorator.
"""

from __future__ import annotations

import hashlib
import ipaddress
import re
import time
import uuid
from collections import OrderedDict, deque

from fastapi import FastAPI, Request, status
from fastapi.responses import JSONResponse
from starlette.middleware.base import BaseHTTPMiddleware

from .config import get_settings


class RequestIdMiddleware(BaseHTTPMiddleware):
    """Attach a stable `X-Request-Id` to every response.

    If the client supplies one we propagate it (handy when the load
    balancer already mints request IDs); otherwise we generate a
    UUID4. The id is also written to `request.state.request_id` so
    handlers and downstream loggers can grab it.
    """

    async def dispatch(self, request: Request, call_next):
        rid = request.headers.get('X-Request-Id') or uuid.uuid4().hex
        request.state.request_id = rid
        response = await call_next(request)
        response.headers['X-Request-Id'] = rid
        return response


# ---------------------------------------------------------------------------
# Rate limiter
# ---------------------------------------------------------------------------

# Per-IP sliding window, one bucket family per protected route. The
# limit on /enroll is intentionally tight (brute-force defense); the
# bucket on the agent-telemetry routes is generous because a real fleet
# posts many requests per minute under steady-state telemetry.
_BUCKET_LIMIT = 30  # requests / window for /enroll
_BUCKET_WINDOW_SECS = 60.0
_ALERT_BUCKET_LIMIT = 600  # requests / window for /v1/alerts/batch
# Generous bucket shared by the other agent-authenticated routes (heartbeat,
# probe pull/result, ioc + model fetch). High enough for steady-state polling
# but bounds an attacker spraying argon2 verifies from one IP.
_AGENT_BUCKET_LIMIT = 1200
# `POST /v1/admin/webhook/test` performs a synchronous (single-attempt) webhook
# delivery inside the request handler, so it's a self-inflicted blocking-IO
# surface. Throttle it tightly and per-ORG (keyed on the org token) rather than
# per-IP so one operator credential can't drive repeated blocking deliveries
# even from many source IPs. A few per minute is plenty for a sanity check.
_WEBHOOK_TEST_BUCKET_LIMIT = 5

# Domain-separation salt for the per-org rate-limit bucket key. Ensures the
# in-memory limiter keys can never collide with the at-rest `org_token_hash`
# (a bare SHA-256 of the token when SOLEN_ORG_TOKEN_PEPPER is unset).
_RATE_LIMIT_KEY_SALT = b'solen-ratelimit-v1:'

# Hard cap on the number of distinct keys we track per bucket family. Without
# this an attacker spoofing source IPs (or a high-cardinality XFF) could grow
# the dict unbounded → memory DoS. We keep the most-recently-seen keys (LRU)
# and evict the oldest once over the cap; an evicted attacker simply gets a
# fresh empty bucket next time, which is acceptable.
_MAX_TRACKED_KEYS = 50_000

_buckets: 'OrderedDict[str, deque[float]]' = OrderedDict()
_alert_buckets: 'OrderedDict[str, deque[float]]' = OrderedDict()
_agent_buckets: 'OrderedDict[str, deque[float]]' = OrderedDict()
_webhook_test_buckets: 'OrderedDict[str, deque[float]]' = OrderedDict()

# Compiled matchers for the agent-authenticated routes we throttle under the
# shared `_agent_buckets`. Each runs an unthrottled argon2 verify otherwise, so
# they're the asymmetric-memory-DoS surface. `enroll` / `alerts batch` keep
# their own (tighter / more generous) dedicated buckets above.
_AGENT_AUTH_PATTERNS = (
    # `GET /v1/alerts` authenticates the agent by header (argon2 verify incl.
    # the dummy-hash branch for unknown agents), so it's part of the same
    # asymmetric-DoS surface. Anchored exact so it never matches the
    # `POST /v1/alerts/batch` path (which keeps its own dedicated bucket above).
    re.compile(r'^/v1/alerts$'),
    re.compile(r'^/v1/agents/[^/]+/heartbeat$'),
    re.compile(r'^/v1/agents/[^/]+/probes/pending$'),
    re.compile(r'^/v1/agents/[^/]+/probes/[^/]+/result$'),
    re.compile(r'^/v1/agents/[^/]+/iocs$'),
    re.compile(r'^/v1/agents/[^/]+/model$'),
    re.compile(r'^/v1/agents/[^/]+/policy$'),
)


def _trusted_proxies() -> list[ipaddress._BaseNetwork]:
    raw = (get_settings().trusted_proxy_cidrs or '').strip()
    nets: list[ipaddress._BaseNetwork] = []
    for part in raw.split(','):
        part = part.strip()
        if not part:
            continue
        try:
            nets.append(ipaddress.ip_network(part, strict=False))
        except ValueError:
            continue
    return nets


def _peer_is_trusted(peer: str, nets: list[ipaddress._BaseNetwork]) -> bool:
    if not nets:
        return False
    try:
        addr = ipaddress.ip_address(peer)
    except ValueError:
        return False
    return any(addr in net for net in nets)


def _client_ip(request: Request) -> str:
    """Return the requester's IP for rate-limit bucketing.

    `X-Forwarded-For` is attacker-controlled unless the request actually
    arrived from a trusted reverse proxy, so we only honor it when the
    immediate TCP peer is inside `SOLEN_TRUSTED_PROXY_CIDRS`. When trusted we
    take the RIGHT-MOST hop that isn't itself a trusted proxy — that's the
    closest address the trusted edge actually observed, and the left-most
    entries are the spoofable client-supplied ones. When unset (or the peer
    isn't trusted) we use the immediate peer's address.
    """
    peer = request.client.host if request.client else '0.0.0.0'
    nets = _trusted_proxies()
    if nets and _peer_is_trusted(peer, nets):
        fwd = request.headers.get('X-Forwarded-For')
        if fwd:
            hops = [h.strip() for h in fwd.split(',') if h.strip()]
            # Walk from the right, skipping our own trusted proxies, and take
            # the first untrusted address — the real client as far as the
            # trusted edge can attest.
            for hop in reversed(hops):
                if not _peer_is_trusted(hop, nets):
                    return hop
            if hops:
                return hops[0]
    return peer


def _org_key(request: Request) -> str:
    """Bucket key for per-org throttling.

    Keyed on a hash of the `X-Org-Token` header so the limit follows the
    operator credential rather than the source IP (an operator behind a
    NAT, or spraying from several IPs, still shares one bucket). The token
    is hashed with a limiter-specific salt so the in-memory bucket map
    never holds a plaintext secret AND its keys are never byte-identical to
    the at-rest `org_token_hash` (which is a bare SHA-256 of the token when
    no pepper is configured). Falls back to the client IP when the header
    is absent (the request will 401 in the handler anyway).
    """
    token = request.headers.get('X-Org-Token')
    if token:
        salted = _RATE_LIMIT_KEY_SALT + token.encode('utf-8')
        return 'org:' + hashlib.sha256(salted).hexdigest()
    return 'ip:' + _client_ip(request)


def _allow(buckets: 'OrderedDict[str, deque[float]]', ip: str, limit: int) -> bool:
    now = time.monotonic()
    q = buckets.get(ip)
    if q is None:
        q = deque()
        buckets[ip] = q
    else:
        buckets.move_to_end(ip)  # LRU touch
    while q and now - q[0] > _BUCKET_WINDOW_SECS:
        q.popleft()
    # Evict the now-empty bucket so idle keys don't accumulate, then re-add
    # only if this request is admitted below.
    if not q:
        buckets.pop(ip, None)
    if len(q) >= limit:
        if q:
            buckets[ip] = q
        return False
    q.append(now)
    buckets[ip] = q
    buckets.move_to_end(ip)
    # Bound total tracked keys (LRU): drop the oldest beyond the cap.
    while len(buckets) > _MAX_TRACKED_KEYS:
        buckets.popitem(last=False)
    return True


def install_rate_limiter(app: FastAPI) -> None:
    """Add an `@app.middleware('http')` that throttles abusive endpoints.

    Bucket families: a tight one for `POST /v1/agents/enroll`
    (brute-force defense), a generous one for `POST /v1/alerts/batch`
    (steady-state telemetry), a shared one for the remaining
    agent-authenticated routes (heartbeat, probe pull/result, ioc + model
    fetch) so an attacker can't spray unthrottled argon2 verifies, and a
    tight per-org one for `POST /v1/admin/webhook/test` (a synchronous
    blocking-IO route). The first three are keyed per-IP; the webhook-test
    bucket is keyed per-org (token hash). All in-memory, single-process,
    with a bounded key count.
    """

    @app.middleware('http')
    async def _rate_limit(request: Request, call_next):
        path = request.url.path
        method = request.method
        bucket = None
        limit = 0
        key = None
        if method == 'POST' and path == '/v1/agents/enroll':
            bucket, limit = _buckets, _BUCKET_LIMIT
        elif method == 'POST' and path == '/v1/alerts/batch':
            bucket, limit = _alert_buckets, _ALERT_BUCKET_LIMIT
        elif method == 'POST' and path == '/v1/admin/webhook/test':
            # Keyed per-org (token hash), not per-IP — see `_org_key`.
            bucket, limit = _webhook_test_buckets, _WEBHOOK_TEST_BUCKET_LIMIT
            key = _org_key(request)
        elif any(p.match(path) for p in _AGENT_AUTH_PATTERNS):
            bucket, limit = _agent_buckets, _AGENT_BUCKET_LIMIT

        if bucket is not None:
            if key is None:
                key = _client_ip(request)
            if not _allow(bucket, key, limit):
                return JSONResponse(
                    status_code=status.HTTP_429_TOO_MANY_REQUESTS,
                    content={'detail': 'rate_limited'},
                    headers={'Retry-After': str(int(_BUCKET_WINDOW_SECS))},
                )
        return await call_next(request)


def reset_rate_limiter() -> None:
    """Test helper — clears the in-memory buckets between tests."""
    _buckets.clear()
    _alert_buckets.clear()
    _agent_buckets.clear()
    _webhook_test_buckets.clear()
