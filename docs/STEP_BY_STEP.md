# Solen — Step-by-Step Guide

This walks through everything from a fresh checkout to a packaged binary
running on a service. For the high-level overview, see the
[`README.md`](../README.md). For the full upgrade roadmap, see
[`UPGRADE_PLAN.md`](UPGRADE_PLAN.md).

## 1) Prerequisites

- **Python**: 3.11+ on macOS, Linux, or Windows
- (Optional) **Docker + Docker Compose** for the backend stack
- (Optional) **PyInstaller** for single-file binaries

## 2) Install

Editable installs are recommended for development — they let you edit code
without re-installing.

```bash
git clone https://github.com/volts-inventory/solen.git
cd solen

# Both packages with their dev extras (pytest, ruff, mypy, type stubs)
pip install -e ./apps/agent[dev] -e ./apps/backend[dev]

# Recommended: enable the pre-commit hooks (ruff lint + format on every commit)
pip install pre-commit
pre-commit install
```

For deployment-style installs without dev tooling, use:

```bash
pip install -r apps/agent/requirements.txt
pip install -r apps/backend/requirements.txt
```

## 3) First run

```bash
solen --version       # solen 0.2.0
solen --health        # quick health probe (exit 0 ok / 1 degraded)
solen --once          # one inference tick
solen --interval 600  # loop every 10 minutes
```

The `solen` console script comes from the editable install. You can also
invoke the module directly: `python -m apps.agent.solen_agent --once`.

Each inference writes a JSON line to `~/.solen/logs.jsonl` with `proba`,
`label`, `features`, top-K `explain`, and `model_source`. The file
rotates at 5 MB (3 backups).

## 4) Auto-update the model (optional)

```bash
# From URL
export SOLEN_MODEL_URL="https://your.cdn/weights.json"
export SOLEN_MODEL_SHA256="<expected-sha256-hex>"   # recommended

# Or from a local path
export SOLEN_MODEL_URL="file:///absolute/path/to/weights.json"
```

The active model is stored at `~/.solen/state/model.json` after a
successful update; the previous version moves to `model.prev.json` so
`solen --rollback` can swap them back.

To pin a specific version (refuse to start unless that exact SHA-256 is
present locally), set `SOLEN_MODEL_PIN_SHA256`.

## 5) Configuration

All knobs accept env vars (`SOLEN_*`) or live in `~/.solen/config.json`.
The most common settings are listed in
[`README.md`](../README.md#configuration); the agent and backend
`config.py` modules are the source of truth for the full list.
Precedence is **env > file > defaults**; bad integer env vars fall
back silently rather than crash the agent.

## 6) Run the backend

```bash
docker compose up --build
# API at        http://localhost:8000
# OpenAPI docs  http://localhost:8000/docs
# Liveness      http://localhost:8000/healthz   (no DB)
# Readiness     http://localhost:8000/readyz    (DB ping)
```

Postgres is only reachable from inside the compose network — it is
**not** published to the host. Override credentials via `.env`:
`POSTGRES_USER`, `POSTGRES_PASSWORD`, `POSTGRES_DB`,
`SOLEN_DEFAULT_ORG_TOKEN`.

## 7) Enroll an agent with the backend

```bash
export SOLEN_BACKEND_URL="http://127.0.0.1:8000"
export SOLEN_ORG_TOKEN="dev-org-token-set-in-compose-env"
solen --enroll
# → {"enrolled": true, "agent_id": "..."}
```

The plaintext API key is returned exactly once (printed to stdout and
saved to `~/.solen/state/agent_identity.json`). Backend stores it as an
**argon2id hash** — there's no way to recover the plaintext after this.

After enrollment, the agent loop sends a heartbeat to
`/v1/agents/{id}/heartbeat` every interval.

## 8) Train a new model

```bash
pip install scikit-learn pandas numpy
python training/train.py
# → apps/agent/models/weights.json
```

The trainer is deterministic (seeded), hashes the dataset, and writes a
manifest. CLI flags expose seed, output paths, and snapshot dirs.

## 9) Deploy new weights

Two paths:

1. **Bundle into the next build** — overwrite `apps/agent/models/weights.json` in the repo, then re-run the PyInstaller build.
2. **Host as a managed rollout** — upload `weights.json` to your CDN, set `SOLEN_MODEL_URL` (and `SOLEN_MODEL_SHA256` for integrity). The agent picks it up on the next tick, swaps atomically, and keeps a rollback copy.

The agent always prefers `~/.solen/state/model.json` over the bundled
file when the active model is present.

## 10) Package a single binary

```bash
./packaging/build_mac.sh        # on macOS
./packaging/build_linux.sh      # on Linux
packaging\build_windows.bat     # on Windows
```

Artifacts land in `dist/`. See [`PACKAGING.md`](PACKAGING.md) for the
service templates (launchd, systemd, Task Scheduler) and verification.

## 11) Run as a service

- **macOS (launchd)**: drop the plist from `packaging/services/solen.launchd.plist` into `~/Library/LaunchAgents/`, edit the absolute paths, then `launchctl load`.
- **Linux (systemd)**: copy `packaging/services/solen.service` to `/etc/systemd/system/`, edit `ExecStart`, then `systemctl enable --now solen`.
- **Windows (Task Scheduler)**: import `packaging/services/solen_task.xml` via Task Scheduler.

## 12) Extend features and collectors

- OS-specific implementations live under `apps/agent/solen_agent/collect/{linux,macos,windows}.py`.
- Cross-platform helpers (e.g. process-tree analyzer) live alongside in `collect/process_tree.py`.
- Feature assembly and the typed feature dict are in `core/features.py`.
- Keep the runtime lightweight; prefer simple heuristics + `psutil` over heavy native bindings unless the benefit is clear.
- Each new collector should ship with unit tests using a fake collector / mocked `psutil`.

## 13) Observability

```bash
# Enable Prometheus metrics
export SOLEN_METRICS_ENABLED=1
export SOLEN_METRICS_HTTP=1
export SOLEN_METRICS_PORT=9464

solen --interval 60 &
curl http://localhost:9464/metrics | head -20
```

The exported series cover inference count and latency, telemetry queue
depth and drops, circuit-breaker openings, and process CPU / memory
percent. Scrape `/metrics` for the full list.

For drift alerts, set `SOLEN_DRIFT_ENABLED=1`. Alerts emit
`event=drift_alert` records to `~/.solen/logs.jsonl` — wire that into
your SIEM by tailing the file.

## 14) Tests

```bash
pytest                              # 66 tests
pytest tests/backend/               # backend only (17 tests)
ruff check .                        # lint
mypy apps/agent/solen_agent/core    # type check (strict)
python -m scenarios.run_all         # cross-OS scenario smoke
```

## 15) Troubleshooting

- If auto-update fails, check `SOLEN_MODEL_URL` reachability and the SHA-256.
- Ensure `~/.solen/state/` is writable.
- Run `solen --once` from a shell to verify local inference before daemonizing.
- Tail `~/.solen/logs.jsonl` for `event=error` records — the structured logger emits typed `kind` values for every swallowed failure.
- Backend won't start? Check `docker compose logs db` for Postgres readiness; the API service waits for `db` health before booting.
