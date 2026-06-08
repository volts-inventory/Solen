"""Solen agent CLI entrypoint.

Argument parsing + dispatch only. The real work lives in:
  - runtime/loop.py    — the inference tick + main loop
  - runtime/enroll.py  — backend enrollment + heartbeat
  - runtime/log.py     — structured JSONL logging
"""

from __future__ import annotations

import argparse
import json

from . import __version__
from .runtime import enroll as enroll_module
from .runtime import log
from .runtime.config import load_config
from .runtime.loop import run_health_check, run_loop, run_once
from .runtime.updater import rollback_model


def _build_parser() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(prog='solen', description='Solen Endpoint ML Agent')
    p.add_argument('--version', action='version', version=f'solen {__version__}')
    p.add_argument('--once', action='store_true', help='Run inference once and exit')
    # default=None so an unset --interval falls through to the config /
    # SOLEN_INTERVAL value instead of always shadowing it with 600.
    p.add_argument('--interval', type=int, default=None, help='Loop with N-second interval')
    p.add_argument('--no-update', action='store_true', help='Disable model auto-update')
    p.add_argument('--health', action='store_true', help='Run a quick health check and exit')
    p.add_argument('--enroll', action='store_true', help='Enroll this agent with the backend and exit')
    p.add_argument('--rollback', action='store_true', help='Rollback to previous model and exit')
    return p


def main(argv: list[str] | None = None) -> int:
    args = _build_parser().parse_args(argv)
    cfg = load_config()
    # Precedence: explicit --interval > config/SOLEN_INTERVAL > final default.
    interval = args.interval if args.interval is not None else cfg.get('interval', 600)
    no_update = args.no_update or bool(cfg.get('no_update'))

    if args.health:
        result = run_health_check(detailed=True)
        assert isinstance(result, dict)
        ok = bool(result.get('ok'))
        print(json.dumps({
            'health': 'ok' if ok else 'degraded',
            'checks': result.get('checks', {}),
        }))
        return 0 if ok else 1

    if args.rollback:
        ok = rollback_model(on_error=log.log_error)
        print(json.dumps({'rollback': bool(ok)}))
        return 0 if ok else 1

    if args.enroll:
        result = enroll_module.enroll()
        print(json.dumps(result))
        return 0 if result.get('enrolled') else 1

    if args.once:
        run_once(no_update, cfg)
        return 0

    run_loop(interval, no_update, cfg)
    return 0


if __name__ == '__main__':
    raise SystemExit(main())
