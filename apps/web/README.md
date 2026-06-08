# @solen/web

The Solen operator console — a React + TypeScript single-page app that
sits on top of the FastAPI backend at `apps/backend` and exposes the
agent fleet, alerts, live endpoint inspection, suppression rules,
retention, and quiet-hours settings to operators.

## Install

Requires Node 20+ and a running Solen backend (default
`http://127.0.0.1:8000`). From the repo root:

```bash
cd apps/web
npm install
```

## Develop

```bash
npm run dev          # Vite dev server on http://127.0.0.1:5173
SOLEN_BACKEND_URL=http://127.0.0.1:8000 npm run dev   # custom backend
```

The dev server proxies `/v1/*`, `/healthz`, and `/readyz` to
`SOLEN_BACKEND_URL` so the SPA can use same-origin requests.

The backend ships with CORS allowed for `http://127.0.0.1:5173` and
`http://localhost:5173` out of the box; override with
`SOLEN_CORS_ALLOW_ORIGINS=https://your.host` (or `*` for any-origin in
local hacking).

## Build

```bash
npm run build        # emits ./dist
npm run preview      # serves ./dist on http://127.0.0.1:4173
npm run typecheck    # tsc --noEmit
```

The production bundle is a static set of files under `dist/`; serve it
from any HTTP server (nginx, Caddy, S3 + CloudFront, GitHub Pages,
…) and point it at the same origin as the backend. When the SPA and
backend share an origin, no CORS configuration is needed.

## Auth

The SPA carries the operator's org token in an `X-Org-Token` header on
every request. The token is captured at the login screen, stored in
`localStorage` under `solen.org_token`, and validated against
`/v1/admin/stats` on load. Sign out clears it.

This is the same `X-Org-Token` the backend's admin API accepts — the
SPA is not a separate trust boundary.

## Pages

| Route | Backend endpoints |
| --- | --- |
| `/login` | `GET /v1/admin/stats` (probe) |
| `/` | `GET /v1/admin/stats`, `GET /v1/admin/stats/timeseries` |
| `/agents` | `GET /v1/agents` |
| `/agents/:id` | `GET /v1/admin/agents/{id}/dossier`, `POST /v1/admin/agents/{id}/decommission`, `POST/GET /v1/admin/agents/{id}/probes`, `GET /v1/admin/probes/{id}` (live inspection) |
| `/alerts` | `GET /v1/admin/alerts`, `PATCH /v1/admin/alerts/state`, `GET /v1/admin/alerts/stream` (live SSE), `GET/POST/DELETE /v1/admin/alert_views` |
| `/alerts/:id` | `GET /v1/admin/alerts/{id}`, `PATCH /v1/admin/alerts/{id}/state`, `PATCH /v1/admin/alerts/{id}/note`, `PATCH /v1/admin/alerts/{id}/assignee` |
| `/settings` | `GET /v1/admin/whoami`, `GET/PUT /v1/admin/retention`, `POST /v1/admin/retention/run`, `GET/PUT /v1/admin/quiet_hours`, `GET/PUT /v1/admin/coalesce_window`, `POST /v1/admin/webhook/test`, `GET/POST/DELETE /v1/admin/suppression_rules`, `POST /v1/admin/suppression_rules/preview` |

## Live inspection

The agent dossier page (`/agents/:id`) mounts an **Inspect** panel that
talks to the backend's probe queue: the SPA enqueues a probe, polls
the result endpoint every ~1.5s for up to 60s, and renders the result
inline when the probe lands in a terminal state.

| Trigger | Probe kind | Renders as |
| --- | --- | --- |
| **Processes** button | `probe.processes` | Sortable process table (PID/PPID/user/RSS/CPU/cmdline) |
| **Connections** button | `probe.connections` | Connection table (local/remote/status/PID/family) |
| **Listening ports** button | `probe.listening_ports` | Deduped listening-socket table |
| **System summary** button | `probe.system` | Pretty-printed JSON |
| **Agent self-check** button | `probe.self_check` | Pretty-printed JSON |

Mutating actions are quarantined into a separate sub-panel so a misclick
on a read-only button can never ship a kill order. Each one demands
explicit param entry and goes through `window.confirm()` before any
network call:

| Sub-panel input | Action kind | Backend safety |
| --- | --- | --- |
| PID number → **SIGTERM / Preview kill** | `action.kill_pid` | Backend rejects `confirm=false`; agent refuses PID ≤1 or own PID; SIGTERM grace, then SIGKILL. `Dry run` toggle (default on) sends `params.dry_run=true` and returns a target snapshot without signalling. |
| Path + optional SHA-256 → **Quarantine / Preview quarantine** | `action.quarantine_file` | Backend rejects `confirm=false`; agent SHA-256-verifies (if supplied) before moving to `~/.solen/quarantine/{sha256}` at mode `0o400`. `Dry run` toggle returns the hash and intended destination without moving the file. |

Below the live panel, a **Probe history** table shows the most recent
probes for this agent with their lifecycle status (`pending` /
`dispatched` / `completed` / `failed` / `expired`). Click any row to
re-render its stored result without re-running the probe.

The UX-relevant constants live at the top of `components/InspectPanel.tsx`:

| Constant | Default | Purpose |
| --- | --- | --- |
| `POLL_INTERVAL_MS` | `1500` | Delay between `GET /v1/admin/probes/{id}` polls. |
| `POLL_TIMEOUT_MS` | `60_000` | Stop polling and surface a timeout error after this long. |

## Layout

```
apps/web/
├── index.html
├── package.json
├── vite.config.ts
├── tsconfig.json
└── src/
    ├── api/
    │   ├── client.ts      # typed fetch wrapper + ApiError + token storage
    │   └── types.ts       # request/response shapes mirroring the Pydantic schemas
    ├── components/
    │   ├── ErrorBanner.tsx
    │   ├── RiskBadge.tsx
    │   ├── SeverityBadge.tsx
    │   └── InspectPanel.tsx   # live probe trigger + poll + result tables
    ├── pages/             # one file per route
    ├── App.tsx            # routes + auth gate + nav shell
    ├── auth.tsx           # AuthProvider / useAuth context
    ├── format.ts          # date / number / id formatters
    ├── styles.css         # single dark theme, no CSS framework
    └── main.tsx
```

No build-time data fetching, no server-side rendering, no state
manager — every page owns its own `useEffect` against `api.*`. Plenty
of room to introduce React Query or similar later if the data flow
grows; the API client returns plain promises so it stays drop-in.
