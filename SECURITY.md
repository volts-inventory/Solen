# Security Policy

## Supported versions

Solen is pre-1.0 and ships from `main`. Security fixes land on `main` and are
released as the next patch version. Older tags do not receive backports.

| Version | Supported |
| ------- | --------- |
| `main`  | Yes       |
| `< 0.1` | No        |

## Reporting a vulnerability

Please report suspected security issues **privately**.

- Preferred: open a [GitHub private security advisory](https://github.com/volts-inventory/solen/security/advisories/new).
- Alternative: email the maintainers (see `CODEOWNERS`).

Please include:

- A description of the issue and its impact.
- Steps to reproduce, ideally with a minimal proof-of-concept.
- The commit SHA or version you tested against.
- Any suggested mitigation.

We will acknowledge your report within **3 business days** and aim to provide
an initial assessment within **10 business days**. We will coordinate a
disclosure timeline with you, defaulting to **90 days** from the initial
report.

## Scope

In scope:

- The endpoint agent (`apps/agent/`).
- The backend API (`apps/backend/`).
- The training pipeline (`training/`).
- Build / packaging scripts (`packaging/`).
- CI/CD configuration (`.github/`).

Out of scope:

- Findings that require physical access to a host already running the agent
  with elevated privileges.
- Denial-of-service via unrealistic resource exhaustion (e.g., 100 GB log
  inputs).
- Reports from automated scanners without a demonstrated impact.

## Hardening notes

The agent is designed to run **without elevated privileges by default**.
Collectors that require elevation must declare so explicitly. Model updates
are verified via SHA-256 (and, planned: signature verification). Telemetry is
opt-in and supports redaction of configurable keys.

If you find a deviation from these properties, please report it.
