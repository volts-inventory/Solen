"""Outbound webhook for alert notifications.

Sends a small JSON payload to `SOLEN_WEBHOOK_URL` whenever an alert's
severity is at or above `SOLEN_WEBHOOK_MIN_SEVERITY` (default `high`).
The body is signed with `HMAC-SHA256(secret, body)` so the receiver
can verify authenticity. We keep the dependency surface tiny — no
queue, no Slack-specific format — because the agent control plane is
self-hosted and the operator is expected to point this at their own
relay (Zapier, n8n, a tiny Lambda, etc.).

Delivery failures retry with exponential backoff inside the
background task. After three failures we log and drop — the alert is
still durably stored on the server, this is best-effort fan-out.
"""

from __future__ import annotations

import hashlib
import hmac
import ipaddress
import json
import logging
import socket
import time
from typing import Any
from urllib import error as urlerror
from urllib import request as urlrequest
from urllib.parse import urlsplit

from ..core.config import get_settings
from ..core.severity import severity_at_or_above

_log = logging.getLogger('solen.webhook')


class _NoRedirectHandler(urlrequest.HTTPRedirectHandler):
    """Refuse to follow redirects.

    A webhook receiver that 3xx-redirects us is an SSRF vector — it can bounce
    the request to a cloud metadata endpoint or an internal host that the
    pre-flight destination check already cleared. We treat any redirect as a
    delivery failure rather than chasing it.
    """

    def redirect_request(self, req, fp, code, msg, headers, newurl):  # noqa: D401
        raise urlerror.HTTPError(
            req.full_url, code, f'redirect refused (SSRF guard): {newurl}', headers, fp
        )


# Install a process-wide opener that refuses redirects, so the module-level
# `urlrequest.urlopen` we call below is SSRF-hardened (and still patchable in
# tests). build_opener also drops the default redirect handler chain.
_OPENER = urlrequest.build_opener(_NoRedirectHandler())
urlrequest.install_opener(_OPENER)


def _is_blocked_address(ip: str) -> bool:
    """True for addresses we must never deliver to (RFC1918 / loopback /
    link-local / metadata / multicast / reserved)."""
    try:
        addr = ipaddress.ip_address(ip)
    except ValueError:
        return True
    # 169.254.169.254 (and the v6 fd00:ec2::254) cloud metadata services fall
    # under link-local, which `is_link_local` already covers.
    return (
        addr.is_private
        or addr.is_loopback
        or addr.is_link_local
        or addr.is_multicast
        or addr.is_reserved
        or addr.is_unspecified
    )


def _validate_destination(url: str) -> str | None:
    """Return an error string if `url` is unsafe to deliver to, else None.

    Requires https and resolves the host, rejecting if ANY resolved address is
    in an internal/metadata range (a DNS name can resolve to multiple A/AAAA
    records; we reject if any is blocked to avoid a rebinding bypass).
    """
    parts = urlsplit(url)
    if parts.scheme != 'https':
        return f'webhook url must be https (got {parts.scheme!r})'
    host = parts.hostname
    if not host:
        return 'webhook url has no host'
    try:
        infos = socket.getaddrinfo(host, parts.port or 443, proto=socket.IPPROTO_TCP)
    except OSError as e:
        return f'webhook host resolution failed: {e}'
    for info in infos:
        sockaddr = info[4]
        ip = sockaddr[0]
        if _is_blocked_address(ip):
            return f'webhook host resolves to a blocked address ({ip})'
    # NOTE (residual DNS-rebinding TOCTOU): we validate the host's resolved IPs
    # here, but `urlopen` below re-resolves the name independently at connect
    # time, so a short-TTL attacker-controlled name could pass this check then
    # rebind to an internal/metadata IP. We deliberately do NOT pin the
    # connection to a validated IP: doing so correctly with urllib means
    # connecting to the IP while still presenting the hostname for TLS SNI and
    # cert verification (a custom HTTPSConnection/handler), which is fragile and
    # easy to get subtly wrong (cert validated against the IP, broken SNI). The
    # residual is accepted because `webhook_url` is operator/server-configured
    # (not agent-controlled), redirects are already refused (`_NoRedirectHandler`),
    # and all private/metadata/reserved ranges are blocked at validation time.
    return None


def should_dispatch(severity: str, min_severity: str) -> bool:
    """Return True when `severity` is at or above `min_severity`."""
    return severity_at_or_above(severity, min_severity)


def _sign(secret: str, body: bytes) -> str:
    return hmac.new(secret.encode('utf-8'), body, hashlib.sha256).hexdigest()


def format_slack_payload(alert: dict[str, Any]) -> dict[str, Any]:
    """Wrap a Solen alert in Slack's Incoming-Webhook payload shape.

    Slack only needs `text` for fallback rendering; `blocks` lets us
    show severity + agent context in a structured way. Field values
    are clipped to avoid Slack's 3000-char block limits.
    """
    severity = str(alert.get('severity', 'info'))
    kind = str(alert.get('kind', 'alert'))
    proba = alert.get('proba')
    proba_text = f'{proba:.3f}' if isinstance(proba, (int, float)) else '—'
    agent_id = str(alert.get('agent_id', 'unknown'))[:8]
    ts = alert.get('ts')
    received = alert.get('received_at', '')
    fallback = (
        f'[{severity.upper()}] {kind} from agent {agent_id} '
        f'(proba={proba_text})'
    )[:200]
    return {
        'text': fallback,
        'blocks': [
            {
                'type': 'section',
                'text': {
                    'type': 'mrkdwn',
                    'text': f'*Solen alert · {severity.upper()}*\n`{kind}`',
                },
            },
            {
                'type': 'section',
                'fields': [
                    {'type': 'mrkdwn', 'text': f'*Agent*\n`{agent_id}`'},
                    {'type': 'mrkdwn', 'text': f'*Proba*\n{proba_text}'},
                    {'type': 'mrkdwn', 'text': f'*Event ts*\n{ts}'},
                    {'type': 'mrkdwn', 'text': f'*Received*\n{received}'},
                ],
            },
        ],
    }


def deliver_alert(payload: dict[str, Any], *, max_attempts: int = 3) -> bool:
    """POST one alert payload to the configured webhook. Returns True on
    success (any 2xx). Skips silently if the URL is unconfigured.

    `max_attempts` bounds retries + backoff. Background fan-out uses the
    default (3, with exponential backoff between tries). The synchronous
    operator test path passes `max_attempts=1` so the worst-case latency
    inside the request handler is a single `webhook_timeout_secs` rather
    than `~3*timeout + 1.5s` of retries and backoff sleeps.
    """
    cfg = get_settings()
    url = cfg.webhook_url
    if not url:
        return False

    dest_error = _validate_destination(url)
    if dest_error is not None:
        # Fail closed: never deliver to an unsafe destination (SSRF guard).
        _log.warning('webhook delivery blocked: %s', dest_error)
        return False

    fmt = (cfg.webhook_format or 'solen').strip().lower()
    if fmt == 'slack':
        wire_payload = format_slack_payload(payload)
        event_header = 'alert.high_severity.slack'
    else:
        wire_payload = payload
        event_header = 'alert.high_severity'

    body = json.dumps(wire_payload, default=str, sort_keys=True).encode('utf-8')
    headers = {
        'Content-Type': 'application/json',
        'User-Agent': 'solen-webhook/0.4',
        'X-Solen-Event': event_header,
    }
    # Slack ignores arbitrary signature headers; only emit when the
    # receiver is expecting the Solen format.
    if cfg.webhook_secret and fmt != 'slack':
        headers['X-Solen-Signature'] = f'sha256={_sign(cfg.webhook_secret, body)}'

    attempts = max(1, max_attempts)
    backoff = 0.5
    for attempt in range(attempts):
        try:
            req = urlrequest.Request(url, data=body, headers=headers, method='POST')
            # `urlopen` here routes through the installed no-redirect opener so
            # a 3xx can't bounce us to an internal host the pre-flight check
            # already cleared.
            with urlrequest.urlopen(req, timeout=cfg.webhook_timeout_secs) as resp:
                if 200 <= resp.status < 300:
                    return True
                _log.warning('webhook non-2xx status=%s attempt=%s', resp.status, attempt)
        except urlerror.URLError as e:
            _log.warning('webhook delivery failed attempt=%s err=%s', attempt, e)
        except Exception as e:  # last-resort guard — never let a bad URL crash the worker
            _log.warning('webhook delivery error attempt=%s err=%s', attempt, e)
        # Don't sleep after the final attempt — there's nothing left to retry,
        # so the backoff would just delay returning the failure.
        if attempt < attempts - 1:
            time.sleep(backoff)
            backoff *= 2
    return False


def dispatch_alerts(alerts: list[dict[str, Any]]) -> None:
    """Fire-and-forget delivery for a list of already-serialized alert dicts.

    Intended to be queued via FastAPI `BackgroundTasks` so the request
    handler returns before any network IO happens. We iterate
    sequentially because the per-alert payloads are tiny and a typical
    batch contains few high-severity events.
    """
    cfg = get_settings()
    if not cfg.webhook_url:
        return
    for payload in alerts:
        deliver_alert(payload)
