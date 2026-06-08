"""Tests for the SSE alert stream.

We only assert the request-time contract — auth and the
`text/event-stream` content type. Verifying that ingested alerts
actually appear in the bytes on the wire requires a real ASGI server
(the in-memory TestClient transport doesn't drive the async generator
loop the same way), and lives in the integration suite.
"""

from __future__ import annotations


def test_stream_requires_org_token(client):
    r = client.get('/v1/admin/alerts/stream')
    assert r.status_code == 401


def test_stream_route_is_registered():
    """The ASGI route is registered at the documented path. Driving the
    async generator end-to-end requires a real server; that lives in the
    integration suite."""
    from apps.backend.app.main import app

    paths = {getattr(r, 'path', None) for r in app.routes}
    assert '/v1/admin/alerts/stream' in paths


def test_stream_stops_when_token_revoked(client, db_session):
    """Per-iteration revalidation: once the connect-time token no longer maps
    to the org (rotated/revoked), the stream emits a terminal event and ends
    rather than streaming forever off the connect-time auth.

    We drive the async generator directly because the in-memory TestClient
    transport doesn't pump the SSE loop.
    """
    import asyncio

    from apps.backend.app.api import admin as admin_api
    from apps.backend.app.core.security import hash_org_token
    from apps.backend.app.db.models import Organization

    # Resolve the seeded org and enroll so it exists. Tokens are hashed at
    # rest, so resolve by the token hash rather than the plaintext column.
    client.post(
        '/v1/agents/enroll',
        json={'org_token': 'test-org-token', 'hostname': 'h1', 'os': 'linux'},
    )
    org = db_session.query(Organization).filter(
        Organization.org_token_hash == hash_org_token('test-org-token')
    ).first()

    class _FakeRequest:
        # Connect-time header carried the (now-to-be-revoked) token.
        headers = {'X-Org-Token': 'test-org-token'}

        async def is_disconnected(self):
            return False

    resp = asyncio.get_event_loop().run_until_complete(
        admin_api.admin_alerts_stream(_FakeRequest(), org=org, poll_secs=0.5)
    )

    # Revoke the token by rotating it out from under the open stream.
    org.org_token_hash = hash_org_token('rotated-new-token')
    db_session.add(org)
    db_session.commit()

    async def _collect():
        chunks = []
        agen = resp.body_iterator
        try:
            async for chunk in agen:
                chunks.append(chunk)
                if 'stream_end' in chunk:
                    break
        finally:
            await agen.aclose()
        return chunks

    chunks = asyncio.get_event_loop().run_until_complete(
        asyncio.wait_for(_collect(), timeout=5.0)
    )
    assert any('stream_end' in c and 'token_revoked' in c for c in chunks)


def test_stream_keeps_running_for_in_grace_prev_token(client, db_session):
    """Per-iteration revalidation must honor the post-rotation grace window: a
    client connected with a token that's now the org's `prev_org_token` (still
    inside its grace window) keeps streaming. Matching `org_token` alone would
    prematurely terminate a validly in-grace client, so the recheck re-resolves
    via the same `resolve_org_by_token` used at connect time.
    """
    import asyncio
    import datetime as dt

    from apps.backend.app.api import admin as admin_api
    from apps.backend.app.core.security import hash_org_token
    from apps.backend.app.db.models import Organization

    client.post(
        '/v1/agents/enroll',
        json={'org_token': 'test-org-token', 'hostname': 'h1', 'os': 'linux'},
    )
    org = db_session.query(Organization).filter(
        Organization.org_token_hash == hash_org_token('test-org-token')
    ).first()

    class _FakeRequest:
        headers = {'X-Org-Token': 'test-org-token'}

        async def is_disconnected(self):
            return False

    resp = asyncio.get_event_loop().run_until_complete(
        admin_api.admin_alerts_stream(_FakeRequest(), org=org, poll_secs=0.5)
    )

    # Rotate the connect-time token to `prev_org_token` with a live grace window.
    org.org_token_hash = hash_org_token('rotated-new-token')
    org.prev_org_token_hash = hash_org_token('test-org-token')
    org.prev_org_token_expires_at = (
        dt.datetime.now(dt.UTC).replace(tzinfo=None) + dt.timedelta(hours=1)
    )
    db_session.add(org)
    db_session.commit()

    async def _collect_until_keepalive():
        chunks = []
        agen = resp.body_iterator
        try:
            async for chunk in agen:
                chunks.append(chunk)
                # The open comment, then a keep-alive after the first poll's
                # revalidation passes, proves the stream survived the recheck.
                if 'keep-alive' in chunk:
                    break
        finally:
            await agen.aclose()
        return chunks

    chunks = asyncio.get_event_loop().run_until_complete(
        asyncio.wait_for(_collect_until_keepalive(), timeout=5.0)
    )
    assert not any('stream_end' in c for c in chunks)
    assert any('keep-alive' in c for c in chunks)


def test_stream_stops_when_prev_token_grace_expired(client, db_session):
    """Once the `prev_org_token` grace window has passed, the connect-time token
    no longer resolves and the stream ends — the grace honors expiry, it isn't
    an open-ended bypass.
    """
    import asyncio
    import datetime as dt

    from apps.backend.app.api import admin as admin_api
    from apps.backend.app.core.security import hash_org_token
    from apps.backend.app.db.models import Organization

    client.post(
        '/v1/agents/enroll',
        json={'org_token': 'test-org-token', 'hostname': 'h1', 'os': 'linux'},
    )
    org = db_session.query(Organization).filter(
        Organization.org_token_hash == hash_org_token('test-org-token')
    ).first()

    class _FakeRequest:
        headers = {'X-Org-Token': 'test-org-token'}

        async def is_disconnected(self):
            return False

    resp = asyncio.get_event_loop().run_until_complete(
        admin_api.admin_alerts_stream(_FakeRequest(), org=org, poll_secs=0.5)
    )

    # Rotate with an ALREADY-EXPIRED grace window.
    org.org_token_hash = hash_org_token('rotated-new-token')
    org.prev_org_token_hash = hash_org_token('test-org-token')
    org.prev_org_token_expires_at = (
        dt.datetime.now(dt.UTC).replace(tzinfo=None) - dt.timedelta(seconds=1)
    )
    db_session.add(org)
    db_session.commit()

    async def _collect():
        chunks = []
        agen = resp.body_iterator
        try:
            async for chunk in agen:
                chunks.append(chunk)
                if 'stream_end' in chunk:
                    break
        finally:
            await agen.aclose()
        return chunks

    chunks = asyncio.get_event_loop().run_until_complete(
        asyncio.wait_for(_collect(), timeout=5.0)
    )
    assert any('stream_end' in c and 'token_revoked' in c for c in chunks)
