"""Solen backend API entrypoint.

Health endpoints follow Kubernetes conventions:
  - /healthz  — liveness probe; returns 200 as long as the process is up.
                Never touches the database.
  - /readyz   — readiness probe; pings the DB pool. Returns 503 if the DB
                isn't reachable so a load balancer can stop sending traffic.
  - /health   — legacy alias for /healthz, kept for backwards compatibility.

Routers:
  - api/agents.py   — enrollment + heartbeat
  - api/alerts.py   — agent alert ingestion + tenant-scoped list
  - api/policies.py — operator CRUD + agent polling (with ETag)
  - api/admin.py    — operator-side agent inventory + alert listing

The operator console is shipped separately as a React SPA in `apps/web`
that consumes these JSON endpoints; the previous server-rendered Jinja
console was removed in 0.4.
"""

from __future__ import annotations

import asyncio
import logging
import time
from contextlib import asynccontextmanager
from typing import AsyncIterator

from fastapi import Depends, FastAPI, Response, status
from fastapi.middleware.cors import CORSMiddleware
from sqlalchemy import text

from .api.admin import router as admin_router
from .api.agents import router as agents_router
from .api.alerts import router as alerts_router
from .api.hunt import router as hunt_router
from .api.iocs import router as iocs_router
from .api.models import router as models_router
from .api.policies import router as policies_router
from .api.probes import router as probes_router
from .api.response import router as response_router
from .core.config import get_settings, validate_default_org_token_for_seeding
from .core.middleware import RequestIdMiddleware, install_rate_limiter
from .db.session import get_db, get_engine
from .services.retention import retention_scheduler_loop

_log = logging.getLogger('solen.main')


@asynccontextmanager
async def lifespan(_app: FastAPI) -> AsyncIterator[None]:
    """FastAPI lifespan handler. Touches the engine on boot to surface DB
    connectivity issues early; never raises so the container stays up for
    probe-driven recovery. Replaces the deprecated `@app.on_event('startup')`."""
    try:
        engine = get_engine()
        with engine.connect() as conn:
            conn.execute(text('SELECT 1'))
    except Exception:
        # Surfaced via /readyz; keep the process up.
        pass

    cfg = get_settings()
    # Refuse to boot with a weak default org token when self-provision seeding
    # is enabled — it's an unauthenticated org-takeover primitive otherwise.
    validate_default_org_token_for_seeding(cfg)
    stop = asyncio.Event()
    retention_task: asyncio.Task | None = None
    if cfg.retention_interval_secs > 0:
        retention_task = asyncio.create_task(
            retention_scheduler_loop(cfg.retention_interval_secs, stop)
        )
    try:
        yield
    finally:
        stop.set()
        if retention_task is not None:
            try:
                await asyncio.wait_for(retention_task, timeout=2.0)
            except (asyncio.TimeoutError, asyncio.CancelledError):
                retention_task.cancel()


app = FastAPI(title='Solen Backend API', version='0.4.0', lifespan=lifespan)
app.add_middleware(RequestIdMiddleware)

_cors_setting = (get_settings().cors_allow_origins or '').strip()
if _cors_setting:
    if _cors_setting == '*':
        # Wildcard origin disables credentialed requests per spec; harmless
        # for the SPA since it carries `X-Org-Token` in a header, not a cookie.
        _allow_origins: list[str] = ['*']
    else:
        _allow_origins = [o.strip() for o in _cors_setting.split(',') if o.strip()]
    app.add_middleware(
        CORSMiddleware,
        allow_origins=_allow_origins,
        allow_credentials=False,
        allow_methods=['*'],
        allow_headers=['*'],
        expose_headers=['ETag', 'X-Request-Id'],
    )

install_rate_limiter(app)


@app.get('/healthz')
def healthz() -> dict[str, str]:
    return {'status': 'ok'}


@app.get('/health')
def health_legacy() -> dict[str, str]:
    """Backwards-compatible alias of /healthz. Prefer /healthz in new clients."""
    return {'status': 'ok'}


@app.get('/readyz')
def readyz(response: Response, db=Depends(get_db)) -> dict[str, str]:
    try:
        result = db.execute(text('SELECT 1')).fetchone()
        if not result:
            response.status_code = status.HTTP_503_SERVICE_UNAVAILABLE
            return {'status': 'degraded', 'reason': 'db_no_result'}
        return {'status': 'ready'}
    except Exception:
        # The DB exception text can carry the DSN / host, so it must never
        # reach this unauthenticated probe. Log it server-side and return a
        # static, opaque reason only.
        _log.warning('readyz db check failed', exc_info=True)
        response.status_code = status.HTTP_503_SERVICE_UNAVAILABLE
        return {'status': 'degraded', 'reason': 'db_error'}


@app.get('/ready')
def ready_legacy(response: Response, db=Depends(get_db)) -> dict[str, str]:
    """Backwards-compatible alias of /readyz."""
    return readyz(response, db)


@app.get('/')
def root() -> dict[str, object]:
    cfg = get_settings()
    return {'name': cfg.service_name, 'ts': int(time.time())}


app.include_router(agents_router)
app.include_router(alerts_router)
app.include_router(policies_router)
app.include_router(admin_router)
app.include_router(probes_router)
app.include_router(response_router)
app.include_router(iocs_router)
app.include_router(hunt_router)
app.include_router(models_router)
