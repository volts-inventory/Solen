"""Structured JSONL logging for the Solen agent.

Replaces the ad-hoc `write_log({...})` helper that lived in `cli.py`. All
agent events go through `log_event()` (or `log_error()` for errors), which
writes one JSON object per line to ~/.solen/logs.jsonl with rotation at 5MB
(3 backups). File and directory permissions are tightened to 0600 / 0700 on
POSIX so the log can't be read by other local users.

This is a thin wrapper over `logging.handlers.RotatingFileHandler` so we get
real rotation (atomic rename, dropped on disk-full instead of crashing) for
free.

This module also exports the `swallow(kind, exc_types=Exception, on_error=None)`
context manager. It replaces the `try: ... except Exception: pass` blocks
scattered throughout the runtime — instead of dropping failures on the floor,
each swallowed exception is logged with a typed `kind` so it shows up in
~/.solen/logs.jsonl as an `event=error` record.
"""

from __future__ import annotations

import contextlib
import json
import logging
import os
import platform
import time
from collections.abc import Iterator
from logging.handlers import RotatingFileHandler
from typing import Any, Callable

from .paths import solen_home

_LOGGER_NAME = 'solen.agent'
_DEFAULT_MAX_BYTES = 5 * 1024 * 1024
_DEFAULT_BACKUPS = 3
_logger: logging.Logger | None = None


class _JsonFormatter(logging.Formatter):
    """Format the LogRecord's `msg` (already a dict) as a single JSON line."""

    def format(self, record: logging.LogRecord) -> str:
        msg = record.msg
        if not isinstance(msg, dict):
            msg = {'message': str(msg)}
        return json.dumps(msg, default=str)


def _build_logger() -> logging.Logger:
    log_path = os.path.join(solen_home(), 'logs.jsonl')
    handler = RotatingFileHandler(
        log_path,
        maxBytes=_DEFAULT_MAX_BYTES,
        backupCount=_DEFAULT_BACKUPS,
        encoding='utf-8',
    )
    handler.setFormatter(_JsonFormatter())

    logger = logging.getLogger(_LOGGER_NAME)
    logger.setLevel(logging.INFO)
    logger.handlers.clear()
    logger.addHandler(handler)
    logger.propagate = False

    if os.name == 'posix' and os.path.isfile(log_path):
        try:
            os.chmod(log_path, 0o600)
        except OSError:
            pass

    return logger


def get_logger() -> logging.Logger:
    """Return the singleton agent logger, lazily initialized."""
    global _logger
    if _logger is None:
        _logger = _build_logger()
    return _logger


def _baseline_record() -> dict[str, Any]:
    return {
        'ts': int(time.time()),
        'hostname': platform.node(),
        'os': platform.platform(),
    }


def log_event(record: dict[str, Any]) -> None:
    """Write a structured event. The caller's keys override ts/hostname/os defaults."""
    merged = _baseline_record()
    merged.update(record)
    get_logger().info(merged)


def log_error(kind: str, details: dict[str, Any] | None = None) -> None:
    log_event({'event': 'error', 'kind': kind, 'details': details or {}})


@contextlib.contextmanager
def swallow(
    kind: str,
    exc_types: type[BaseException] | tuple[type[BaseException], ...] = Exception,
    on_error: Callable[[str, dict[str, Any]], None] | None = None,
) -> Iterator[None]:
    """Run the wrapped block; if it raises one of `exc_types`, log it and continue.

    Replaces `try: ... except Exception: pass` patterns. Every swallowed
    exception emits a structured error event so the failure is observable.

    Pass `on_error=callback` to deliver the error to a custom sink; otherwise
    it's written via `log_error` to the agent's JSONL log.

    Example:
        with swallow('telemetry_export_error'):
            self._export_http(batch)
    """
    try:
        yield
    except exc_types as e:
        details = {'error': str(e), 'type': type(e).__name__}
        if on_error is not None:
            try:
                on_error(kind, details)
            except Exception:
                # If the user's sink itself raises, fall back to the file log.
                # Suppress any failure in the fallback too — the whole point of
                # `swallow` is "execution continues no matter what".
                with contextlib.suppress(Exception):
                    log_error(kind, details)
        else:
            with contextlib.suppress(Exception):
                log_error(kind, details)
