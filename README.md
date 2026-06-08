<div align="center">

# Solen

[Install][install] • [Configuration][configuration] • [Documentation][documentation] • [Contribute][contribute]

[![License: MIT](https://img.shields.io/badge/License-MIT-yellow.svg)][license]
[![Python](https://img.shields.io/badge/python-3.11%2B-blue.svg)](#prerequisites)
[![Platforms](https://img.shields.io/badge/platforms-macOS%20%7C%20Linux%20%7C%20Windows-lightgrey.svg)](#features)
[![Release](https://img.shields.io/badge/release-v0.4.0-green.svg)][changelog]

<!-- A screenshot of the operator console belongs here once an asset exists. -->

</div>

Solen is a self-hosted endpoint security agent that flags suspicious activity on
macOS, Linux, and Windows using a small machine-learning model that runs on the
device itself.

## Table of Contents

- [Introduction](#introduction)
- [Features](#features)
- [Prerequisites](#prerequisites)
- [Install](#install)
- [Configuration](#configuration)
- [Roadmap](#roadmap)
- [Getting help](#getting-help)
- [Contribute](#contribute)

## Introduction

It is a story as old as the modern SOC. A small platform team — watching a
vendor's agent eat RAM, phone home to a cloud they can't see into, and bill them
per seat for verdicts it flatly refuses to explain — decides they have had
enough. This is what they built instead.

**Solen** puts a lightweight agent on each host, points it at a backend you also
run, and gives you one dashboard of risk scores, alerts, and — for every single
verdict — an explanation of *why* it fired. No telemetry leaves infrastructure
you control, and the whole thing is one Python process on the endpoint and a
FastAPI service plus Postgres in the back.

It's for small platform, SRE, or security teams who want endpoint visibility on
a mixed fleet without paying for a heavy commercial EDR or handing their data to
a third-party SaaS — and for researchers, CTF organisers, and anyone who wants a
hackable EDR baseline to learn from or build on.

Four ideas hold the whole project together:

- **Verdicts run on the endpoint, and they explain themselves.** A pure-Python
  model scores each host locally, and every alert ships the top features that
  drove it. There are no black boxes to take on faith.
- **Your data stays yours.** The backend is self-hosted. Telemetry is recursively
  PII-redacted and never goes anywhere you didn't send it.
- **One process, not a platform.** An unprivileged agent on the endpoint, one API
  service and a database behind it. No kernel of the week, no vendor cloud.
- **Hackable on purpose.** MIT-licensed, the evaluator is a few hundred lines of
  Python, and the model is a single JSON file. Read it, fork it, retrain it on
  your own fleet.

## Features

- **On-device inference.** A pure-Python logistic-regression evaluator — no
  PyTorch or TensorFlow at runtime — scores a host from a single JSON weights
  file in well under 5 ms, with top-K feature explanations on every verdict.
- **Real detection signals.** Suspicious process names, hidden files, unusual
  listening ports, parent/child process trees (Office → shell, browser →
  python), persistence (LaunchAgents, Run keys, autostart, systemd-user,
  crontab), and outbound connections to non-private IPs.
- **Deeper detectors.** [MITRE ATT&CK][attack]-mapped indicator-of-attack rules,
  an IOC matcher over process hashes / outbound IPs, and a Linux memory-anomaly
  scanner for `rwx` / injected / reflective regions (T1055 / T1620).
- **Opt-in exec prevention.** Linux [fanotify][fanotify] `FAN_OPEN_EXEC_PERM`
  synchronously denies execution of blocklisted binaries *before they run*.
- **Atomic model auto-update** from a URL with SHA-256 verification, rollback,
  and version pinning — fail-closed for anything fetched over the network.
- **Threat-intel import.** Feed indicators from any source that exports
  [STIX 2.1][stix] or CSV; they light up detection immediately but stay
  *detect-only* until you promote them to drive prevention.
- **Retrain on your own telemetry.** Labels are derived automatically by
  corroboration — no hand-labeling — producing a *candidate* model that reaches
  agents only once you promote it.
- **Durable and private by default.** An offline SQLite queue (WAL, `0o600`)
  keeps events through crashes and network outages; pluggable telemetry
  exporters cover file, HTTP, syslog, or the Solen backend.
- **Operator console.** A React SPA with a 24-hour overview, agent inventory with
  per-agent risk scores, an alert queue with bulk triage and free-text search,
  per-alert drivers / features / neighbours, and a per-agent dossier.
- **Live endpoint inspection.** Queue read-only probes — processes, connections,
  listening ports, system summary, agent self-check — and audited mutating
  actions (`SIGTERM` a PID, quarantine a file) straight from the dossier.
- **Operations-ready backend.** [argon2id][argon2]-hashed credentials, idempotent
  alert ingest, versioned policy distribution with RFC-7232 ETags, suppression
  rules, fingerprint coalescing, HMAC / Slack webhooks with quiet-hours gating,
  a retention scheduler, and an append-only audit log.
- **Wires into your stack.** [Prometheus][prometheus] `/metrics`, structured
  JSONL logs, per-feature drift detection, a `solen --health` probe, and
  Kubernetes-friendly `/healthz` + `/readyz`.

## Prerequisites

**Required:**

- Python 3.11 or newer (the agent and backend are both Python packages).
- Docker + Docker Compose, to run the backend stack (FastAPI + Postgres).
- Node.js 18+ and npm, to build or serve the operator console.

**Optional, but recommended:**

- A Linux host with `CAP_SYS_ADMIN` if you want to try synchronous exec
  prevention; `CAP_NET_ADMIN` enables the real kernel process-event source.
- A Postgres instance you manage in production, instead of the bundled
  dev container.
- An HMAC-verifying webhook receiver (or a Slack Incoming Webhook) for
  high-severity alert delivery.

> [!WARNING]
> Exec prevention (`SOLEN_PREVENTION_ENABLED`) is **off by default and
> high-risk**. It uses Linux fanotify to synchronously `DENY` `execve`, needs
> `CAP_SYS_ADMIN`, and **fails open** — degrading to detection-only if it can't
> arm. Try it somewhere disposable before pointing it at anything you care about.

> [!IMPORTANT]
> The bundled detector is an **explainable baseline meant to be retrained on your
> own fleet**, not a turnkey commercial EDR. Change `SOLEN_DEFAULT_ORG_TOKEN` and
> the default Postgres credentials before any real deployment, and read
> [`docs/DETECTION_HARDENING.md`][hardening] for the road from baseline to
> production-grade detection.

## Install

```bash
git clone https://github.com/volts-inventory/solen.git
cd solen

# Editable install of both Python packages with their dev extras.
python -m venv .venv && source .venv/bin/activate
pip install -e ./apps/agent[dev] -e ./apps/backend[dev]
```

That's enough to run the agent locally (`solen --once`). To bring up the control
plane and console:

```bash
docker compose up --build          # API on :8000, OpenAPI at /docs
cd apps/web && npm install && npm run dev   # console on :5173
```

New here? The [step-by-step guide][step] walks through install, enrol, and
deploy end to end. Standalone binaries are covered in
[`docs/PACKAGING.md`][packaging].

The agent is driven by a handful of flags:

- `solen --once` — score this host once, write a JSON line, and exit.
- `solen --interval 600` — loop forever, scoring every 10 minutes.
- `solen --enroll` — register this host with the backend.
- `solen --health` — one-shot health probe (exit `0` ok / `1` degraded).
- `solen --rollback` — revert to the previously installed model.

To connect a host to the backend, set `SOLEN_BACKEND_URL` and `SOLEN_ORG_TOKEN`,
run `solen --enroll` to register, then `solen --interval 600` to start scoring.
Sign in to the console at <http://127.0.0.1:5173> with your org token.

## Configuration

All settings are read from `SOLEN_*` environment variables or
`~/.solen/config.json`, with precedence **env > file > defaults**. The most
common ones:

| Setting | Variable | Notes |
| --- | --- | --- |
| Loop interval (seconds) | `SOLEN_INTERVAL` | Default `600`, minimum `30`. |
| Backend URL | `SOLEN_BACKEND_URL` | e.g. `https://solen.internal`. |
| Org token (enrolment) | `SOLEN_ORG_TOKEN` | Required for `--enroll`. |
| Model download URL | `SOLEN_MODEL_URL` | `https://` (verified) or `file://`. |
| Expected model SHA-256 | `SOLEN_MODEL_SHA256` | Mandatory for network fetches. |
| Telemetry exporter | `SOLEN_TELEMETRY_EXPORTER` | `file`, `http`, `syslog`, `backend`. |
| Prometheus metrics | `SOLEN_METRICS_ENABLED` | `1` to serve `/metrics` on `9464`. |
| IOA / IOC / memscan | `SOLEN_IOA_ENABLED` … | Detector toggles; on by default. |
| Exec prevention | `SOLEN_PREVENTION_ENABLED` | **Off by default (high-risk).** |
| Webhook output format | `SOLEN_WEBHOOK_FORMAT` | `solen` (default) or `slack`. |

The full configuration matrix lives in [`docs/STEP_BY_STEP.md`][step].

## Roadmap

Solen is `v0.4`. What's next, in rough order:

- JWT operator auth with role scopes (`admin / operator / readonly`) across the
  console and admin API.
- A signed-manifest model registry (`ed25519`) with agent signature
  verification and staged canary rollout.
- `LISTEN/NOTIFY`-backed SSE so the live alert stream scales past one worker.
- Deeper endpoint context — auditd / eBPF on Linux, ETW on Windows,
  EndpointSecurity on macOS — and on-demand file scanning / hash reputation.
- A network-isolation response action alongside the existing kill and quarantine.

The longer view is in [`docs/UPGRADE_PLAN.md`][upgrade]; the working checklist is
in [`Todo.md`][todo].

## Getting help

- **Setup and deployment** — [`docs/STEP_BY_STEP.md`][step].
- **How it's put together** — [`docs/ARCHITECTURE_REVIEW.md`][architecture].
- **The API** — the live OpenAPI docs at `http://localhost:8000/docs`.
- **Release history** — [`CHANGELOG.md`][changelog].
- **A suspected vulnerability** — follow [`SECURITY.md`][security] and open a
  private advisory rather than a public issue.

Anything else, open an issue.

## Contribute

[![PRs Welcome](https://img.shields.io/badge/PRs-welcome-brightgreen.svg)][contributing]

Contributions are welcome, and Solen is small enough to actually read in an
afternoon. :heart:

- **Fix a bug or sharpen a detector.** The agent collectors and detection rules
  live under `apps/agent/solen_agent/collect/`.
- **Improve the backend or console.** FastAPI service in `apps/backend/`, React
  SPA in `apps/web/`.
- **Harden detection.** [`docs/DETECTION_HARDENING.md`][hardening] is a standing
  list of where the baseline can become real.
- **Improve the docs.** If something tripped you up, it'll trip up the next
  person too.

The full workflow — environment setup, linting, testing, conventional commits,
and PR expectations — is in [`CONTRIBUTING.md`][contributing]. Code ownership is
recorded in [`CODEOWNERS`][codeowners].

## License

Solen is released under the [MIT License][license].

<!-- Reference links -->

[install]: #install
[configuration]: #configuration
[documentation]: #getting-help
[contribute]: #contribute
[step]: docs/STEP_BY_STEP.md
[packaging]: docs/PACKAGING.md
[hardening]: docs/DETECTION_HARDENING.md
[architecture]: docs/ARCHITECTURE_REVIEW.md
[upgrade]: docs/UPGRADE_PLAN.md
[changelog]: CHANGELOG.md
[contributing]: CONTRIBUTING.md
[security]: SECURITY.md
[codeowners]: CODEOWNERS
[license]: LICENSE
[todo]: Todo.md
[attack]: https://attack.mitre.org/
[fanotify]: https://man7.org/linux/man-pages/man7/fanotify.7.html
[stix]: https://oasis-open.github.io/cti-documentation/stix/intro
[argon2]: https://en.wikipedia.org/wiki/Argon2
[prometheus]: https://prometheus.io/
