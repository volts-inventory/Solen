# Contributing to Solen

Thanks for your interest in improving Solen. This document covers the day-to-day
workflow: setting up a development environment, the style we expect, how we run
tests, and how to land changes.

## Development setup

Solen uses Python 3.11+ and is structured as two installable packages:

```bash
# Clone
git clone https://github.com/volts-inventory/solen.git
cd solen

# Install both packages in editable mode with dev extras
python -m venv .venv
source .venv/bin/activate
pip install -e ./apps/agent[dev] -e ./apps/backend[dev]

# Install the pre-commit hooks
pre-commit install
```

## Running things locally

```bash
# Single inference run (no auto-update)
python -m apps.agent.solen_agent.cli --once --no-update

# Backend (requires Postgres; easiest via docker compose)
docker compose up --build
```

## Tests

```bash
# Unit tests
pytest

# Cross-OS scenario smoke (Linux runner)
python -m scenarios.run_all

# Type check (core only; runtime is gradually adopting types — see UPGRADE_PLAN.md)
mypy apps/agent/solen_agent/core

# Lint + format
ruff check .
ruff format --check .
```

There is no hosted CI yet — please run the lint, type check, and tests
locally before opening a PR. The pre-commit hooks catch the lint/format
checks automatically on `git commit`.

## Code style

- **Formatting**: `ruff format` (Black-compatible). Don't hand-format.
- **Linting**: `ruff check` with the rules in `pyproject.toml`.
- **Types**: New code in `apps/agent/solen_agent/core/` and `runtime/` should be
  type-annotated and pass `mypy --strict` for that module.
- **Comments**: Prefer self-explanatory code. Comment the *why* (non-obvious
  invariants, workarounds), not the *what*.
- **Errors**: Avoid bare `except Exception: pass`. If you must swallow, route
  through the agent's `on_error` callback or the backend logger so the failure
  is observable.

## Commit messages

We follow [Conventional Commits](https://www.conventionalcommits.org/) for
clarity and to enable automated changelog generation later:

```
feat(agent): add process-tree feature collector
fix(backend): use constant-time api_key compare
docs: link upgrade plan from README
chore(ci): pin actions to commit SHAs
```

Allowed types: `feat`, `fix`, `perf`, `refactor`, `test`, `docs`, `build`,
`ci`, `chore`, `revert`.

## Pull requests

- Branch from `main` (or the active integration branch).
- Keep PRs focused. Refactors and behavior changes should be separate commits
  (or separate PRs) where practical.
- Update `CHANGELOG.md` under `## [Unreleased]` for any user-visible change.
- Add or update tests for new behavior.
- Reviewers will look for: tests, observability (logs/metrics where relevant),
  no silently-swallowed errors, and no new `requirements.txt` deps without
  justification (the agent runtime aims to stay light).

## Security

Please do **not** open public issues for vulnerabilities. See `SECURITY.md`.

## License

By contributing, you agree that your contributions will be licensed under the
[MIT License](LICENSE).
