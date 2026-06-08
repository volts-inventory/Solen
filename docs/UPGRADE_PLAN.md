# Solen Upgrade Plan

This document captures the roadmap for taking Solen from a working
proof-of-concept to a production-grade SaaS endpoint security platform. It is
organized into themed phases. Each phase has a goal, a concrete checklist, and
a "definition of done" so progress is unambiguous.

The current PR addresses **Phase 1 (project hygiene)** and a small slice of
**Phase 3 (backend hardening — constant-time API key comparison)**. The
remainder is sequenced for follow-up PRs.

---

## Phase 1 — Project hygiene

**Goal:** make the repository look and behave like a real, maintained OSS
project so contributors and downstream users can trust it.

- [x] `LICENSE` file (MIT) — README claimed MIT but no file existed.
- [x] `.gitignore` covering Python, virtualenvs, tooling caches, OS junk, Solen runtime artifacts.
- [x] Remove committed `.DS_Store` files at repo root and under `apps/`.
- [x] `CHANGELOG.md` (Keep-a-Changelog format) with `[Unreleased]` and `0.1.0` baseline.
- [x] `CONTRIBUTING.md` (dev setup, style, conventional commits).
- [x] `SECURITY.md` (private disclosure via GitHub advisories, scope, response SLAs).
- [x] `CODEOWNERS`.
- [x] `pyproject.toml` (PEP 621) for both `apps/agent/` and `apps/backend/`, with console-script entrypoint for the agent.
- [x] Root `pyproject.toml` with shared `ruff`, `mypy`, `pytest`, and `coverage` config.
- [x] `.pre-commit-config.yaml` running ruff + ruff-format + standard hooks.
- [x] `__version__` constant in `solen_agent`; CLI exposes `--version`; heartbeat reports the real version.
- [x] README polish — drop dangling header, link architecture doc + upgrade plan.
- [x] Type annotations on `solen_agent.core`; `mypy --strict` clean.

**Definition of done:** new clones can run `pre-commit install && pytest`
without surprises. (Hosted CI deferred — contributors run lint/tests locally;
pre-commit handles the format/lint gate on commit.)

---

## Phase 2 — Agent code quality

**Goal:** trim the rough edges in the agent so the runtime is predictable,
observable, and easy to extend.

- [x] Split `cli.py` (was 393 lines, now 71) into:
  - `cli.py` — argument parsing + dispatch only
  - `runtime/loop.py` — `run_once` + main loop + signal handling
  - `runtime/enroll.py` — enroll + heartbeat
  - `runtime/log.py` — JSONL logger backed by `RotatingFileHandler`
- [x] Replace hand-rolled env parsing in `runtime/config.py` with `pydantic-settings.BaseSettings(env_prefix='SOLEN_')`.
- [x] Introduce the `swallow(kind, on_error=None)` context manager and apply it to `runtime/telemetry.py` (3 sites). Bare excepts in `runtime/loop.py` and `runtime/enroll.py` were eliminated by Phase 2a; remaining bare excepts in `runtime/updater.py`, `runtime/drift.py`, `runtime/metrics.py` are tracked as Phase 2c follow-up.
- [x] Structured logger via `logging` + JSON formatter — `runtime/log.py`.
- [x] Fix blocking `psutil.cpu_percent(interval=0.1)` in `core/features.py` — warm up at module import, sample non-blocking.
- [x] Type-annotate `core/`; `mypy --strict` clean. (Type-annotate `runtime/` is Phase 2c.)
- [ ] Tighten the suspicious-names list per OS so `windows.py` doesn't flag baseline `powershell.exe`. (Tracked separately — the new process-tree feature is the more accurate signal.)
- [ ] (Optional) Drop `requests` runtime dep — saves ~5 MB in PyInstaller bundles.

**Definition of done:** `cli.py` < 100 lines ✅, no bare excepts in
`runtime/loop.py` or `runtime/enroll.py` ✅, `mypy --strict` clean on
`core/` ✅. Remaining items folded into Phase 2c.

---

## Phase 3 — Backend hardening

**Goal:** make the backend safe to expose beyond localhost.

- [x] Compare API keys with `secrets.compare_digest` instead of `==` (Phase 1).
- [x] Hash API keys at rest with argon2id (Phase 3a).
- [x] Pydantic Settings for backend config — `BackendSettings` with `DATABASE_URL`, default-org seed, argon2 work-factor knobs (Phase 3a).
- [ ] Repository + service layer (the empty `repositories/` and `services/` packages already hint at this).
- [ ] Structured logging with request IDs (middleware) + access log.
- [x] Split `/healthz` (liveness, no DB) from `/readyz` (DB ping, returns 503 on failure) (Phase 3a).
- [x] Close the agent_id timing oracle in heartbeat — verify against a dummy hash on unknown agents so KDF cost is constant-time (Phase 3a).
- [ ] Rate limiting (slowapi) on `/v1/agents/enroll`.
- [x] Production Dockerfile: multi-stage, pinned Python 3.12, non-root user (`solen` uid 10001), `tini` as PID 1, container HEALTHCHECK (Phase 3a).
- [x] `docker-compose.yml`: Postgres no longer published to host, healthchecks via `depends_on { condition: service_healthy }`, creds externalized via `.env`-overridable variables (Phase 3a).
- [x] Backend tests with `httpx` + in-memory SQLite + StaticPool (17 cases). `testcontainers-postgres` integration suite is Phase 3c follow-up.
- [ ] JWT auth + multi-tenancy scoping middleware.
- [ ] OpenTelemetry instrumentation for FastAPI + SQLAlchemy.
- [ ] Helm chart skeleton.

**Definition of done:** all endpoints have tests, no plaintext credentials at
rest, OpenTelemetry traces flow end-to-end from agent to backend.

---

## Phase 4 — Observability & operations

- [x] Replace custom `runtime/metrics.py` text formatter with `prometheus_client` (histograms, HELP/TYPE lines, isolated registries) — Phase 4.
- [x] Persist agent drop counts and circuit-open events as Prometheus counters: `solen_telemetry_drops_total`, `solen_telemetry_circuit_open_total` — Phase 4.
- [x] Move agent log rotation to `logging.handlers.RotatingFileHandler` — Phase 2a.
- [ ] OpenTelemetry trace context propagation from agent heartbeat into backend.
- [ ] Backend `/metrics` (FastAPI middleware).

---

## Phase 5 — Detection depth

Per the existing `Todo.md` "Collection & Detection" backlog, in priority order:

1. ✅ **Process tree / parent-child tracking** (Phase 5) — `collect/process_tree.py` adds the `suspicious_parent_pairs` feature counting `(SUSPICIOUS_PARENT → SHELL_LIKE)` edges. Office spawning powershell / browser spawning python / mail spawning cmd. Native back-ends (EndpointSecurity / ETW / auditd / eBPF) tracked as a follow-up.
2. **Persistence enumerators** — LaunchAgents/LaunchDaemons (macOS), Run keys + Scheduled Tasks (Windows), systemd units + cron (Linux).
3. **File hash + reputation** — SHA-256 of executables; optional VirusTotal lookup behind a feature flag.
4. **YARA rule scanning** — opt-in via `yara-python` on hot files.
5. **Network beacon detection** — periodic `psutil.net_connections` snapshots + flow stats + DNS heuristics.
6. **Memory / injection detection** — module integrity, injection heuristics.

Each new collector should ship with cross-OS fixtures and unit tests using mocked `psutil`.

---

## Phase 6 — Model & training upgrades

- [ ] LightGBM (GBDT) compact evaluator with dual-loader (logistic OR GBDT) — already in `Todo.md` as v2.
- [ ] Ed25519 signature verification on model downloads (in addition to SHA-256).
- [ ] Staged rollout (canary % → ring deployment).
- [ ] Per-OS calibration / thresholds.
- [ ] Multi-model ensembles + A/B evaluation.

---

## Phase 7 — Frontend console

Tracked separately under `docs/ARCHITECTURE_REVIEW.md` ("Web Console
Architecture"). Not in scope for this upgrade plan beyond making sure backend
APIs are ready for it.

---

## PR sequencing — what shipped vs. what's next

**Shipped (0.2.0)**

1. ✅ **PR #1 — Project hygiene.** LICENSE, CHANGELOG, CONTRIBUTING, SECURITY, CODEOWNERS, pyproject.toml × 2, ruff/mypy/pytest config, pre-commit, secrets.compare_digest fix.
2. ✅ **PR #2 — Phase 2a agent refactor.** cli.py 393 → 71 lines, structured logger, fix blocking cpu_percent. 8 → 18 tests.
3. ✅ **PR #3 — Phase 2b config & error handling.** pydantic-settings, swallow() context manager. 18 → 33 tests.
4. ✅ **PR #4 — Phase 3a backend hardening.** argon2 API-key hashing, healthz/readyz split, hardened Dockerfile + compose, backend test suite, agent_id timing-oracle fix. 33 → 49 tests.
5. ✅ **PR #5 — Phase 5 process tree.** suspicious_parent_pairs feature. 49 → 59 tests.
6. ✅ **PR #6 — Phase 4 observability.** prometheus_client metrics, telemetry drop counter. 59 → 66 tests.

**Next**

7. **PR #7 — Phase 2c.** Type-annotate `runtime/`, replace remaining bare excepts in `runtime/updater.py`/`drift.py`/`metrics.py` with `swallow()`.
8. **PR #8 — Phase 3b.** JWT auth, multi-tenancy middleware, rate limit on enroll, request-ID middleware, structured backend logs.
9. **PR #9 — Phase 5 (cont).** Persistence enumerators (LaunchAgents, Run keys, systemd units, cron).
10. **PR #10 — Phase 5 (cont).** File hash + reputation; YARA scanning behind a feature flag.
11. **PR #11 — Phase 6.** GBDT (LightGBM) compact evaluator + dual-loader; Ed25519 signature verification on model downloads.
12. **PR #12 — Phase 3c.** OpenTelemetry instrumentation; `testcontainers-postgres` integration suite; backend `/metrics` middleware.

Phasing this way keeps each PR reviewable in under ~500 lines of diff and
keeps the agent runnable at every step.
