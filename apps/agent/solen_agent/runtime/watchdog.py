"""Userspace tamper-detection watchdog.

A daemon thread that periodically looks for signs the agent or its trust anchors
have been tampered with, and emits `tamper_*` telemetry/log events when it sees
one. It checks the things a userspace process genuinely *can* check:

  * `tamper_model_changed` — the sha256 of the active/bundled model file changed
    from the baseline captured at startup (an attacker swapping the model to
    blind detection);
  * `tamper_perms` — the agent home / state dir is no longer owner-only
    (`0o700`-ish) on POSIX, i.e. world/group-accessible state another local
    user could read or poison;
  * `tamper_identity` — the process's own start identity (pid + euid) changed
    from what was recorded at start (a coarse re-exec / privilege change signal).

It DETECTS and reports; it does NOT PREVENT. Real tamper-PROOFING — making the
agent un-killable / its files un-modifiable — requires a protected OS service
(Windows PPL / a kernel driver), a signed system extension, or equivalent, none
of which a userspace Python process can provide. The watchdog is the honest,
feasible half: observe and alert.

`check_once()` runs one full pass and returns the list of signals found, for
deterministic testing. `start()/stop()` mirror `MetricsSampler`.
"""

from __future__ import annotations

import hashlib
import os
import sys
import threading
from typing import Any

from . import log
from . import updater as _updater
from .paths import solen_home, state_dir


def _resource_path(relative_path: str) -> str:
    """Resolve a bundled resource path (mirrors loop._resource_path)."""
    base = getattr(sys, '_MEIPASS', None)
    if base:
        return os.path.join(base, relative_path)
    base = os.path.abspath(os.path.join(os.path.dirname(__file__), '..', '..'))
    return os.path.join(base, relative_path)


def _active_model_path() -> str:
    active = os.path.join(state_dir(), 'model.json')
    if os.path.isfile(active):
        return active
    return _resource_path(os.path.join('models', 'weights.json'))


def _sha256_file(path: str) -> str | None:
    """sha256 a file streamed. None on any error / missing file."""
    h = hashlib.sha256()
    try:
        with open(path, 'rb') as f:
            while True:
                chunk = f.read(1 << 16)
                if not chunk:
                    break
                h.update(chunk)
    except OSError:
        return None
    return h.hexdigest()


class AgentWatchdog(threading.Thread):
    """Periodic userspace tamper-detection. Detects, never prevents."""

    def __init__(
        self,
        model_path: str | None = None,
        check_secs: float = 30.0,
        on_signal: Any = None,
    ) -> None:
        super().__init__(daemon=True, name='solen-watchdog')
        self._model_path = model_path
        self.check_secs = max(1.0, float(check_secs))
        self._stop = threading.Event()
        # Optional sink for signals (e.g. telemetry submit); log is always used.
        self._on_signal = on_signal

        # Baselines captured lazily on the first check so a freshly written
        # model / fixed perms at startup establishes the reference, not a stale
        # earlier value.
        self._baseline_ready = False
        self._model_hash: str | None = None
        # Pin the EXACT path we baseline against at baseline time. The old code
        # re-resolved the model path every tick, so the resolver flipping
        # between the active `model.json` and the bundled weights produced false
        # `tamper_model_changed` (and could miss a real tamper of whichever file
        # wasn't currently resolved). We watch one pinned path and treat its
        # appear/disappear as its own condition.
        self._watched_path: str | None = None
        self._model_present: bool | None = None
        # Baseline of the operator-update sidecar so we can flag an UNEXPECTED
        # sidecar change (a local forgery attempt). See note in check_once.
        self._sidecar_hash: str | None = None
        self._start_pid = os.getpid()
        self._start_euid: int | None = self._euid()
        # Latch for the perms signal: unlike the model/identity checks (which
        # re-baseline after firing), a loose-perms condition persists across
        # ticks. Without a latch it re-emits every tick — an alert/log flood.
        # We track the set of paths currently in the alerted state and only
        # emit when a path *enters* that state; it's cleared when perms are
        # fixed so a later regression alerts again.
        self._perms_alerted: set[str] = set()

    @staticmethod
    def _euid() -> int | None:
        geteuid = getattr(os, 'geteuid', None)
        if geteuid is None:
            return None
        try:
            return int(geteuid())
        except OSError:
            return None

    def _resolve_model_path(self) -> str:
        if self._model_path:
            return self._model_path
        return _active_model_path()

    @staticmethod
    def _last_update_hash() -> str | None:
        """Read the sha256 the updater/rollback recorded for the model it
        last deliberately installed, if any. None on missing/unreadable."""
        try:
            with open(_updater.last_update_hash_path()) as f:
                value = f.read().strip()
        except OSError:
            return None
        return value or None

    def _emit(self, signal: str, **details: Any) -> None:
        record: dict[str, Any] = {'event': signal, 'tamper': True}
        record.update(details)
        try:
            log.log_event(record)
        except Exception:
            pass
        if self._on_signal is not None:
            try:
                self._on_signal(record)
            except Exception:
                pass

    @staticmethod
    def _sidecar_value() -> str | None:
        """Current bytes of the local update sidecar (None if absent)."""
        return AgentWatchdog._last_update_hash()

    def _establish_baseline(self) -> None:
        # Pin the path now so subsequent ticks compare against a STABLE target
        # rather than re-running the (possibly flipping) resolver.
        self._watched_path = self._resolve_model_path()
        self._model_hash = _sha256_file(self._watched_path)
        self._model_present = os.path.isfile(self._watched_path)
        self._sidecar_hash = self._sidecar_value()
        self._baseline_ready = True

    def check_once(self) -> list[str]:
        """Run one detection pass. Returns the signals found this pass.

        Fully defensive: never raises. Exposed for deterministic testing.
        """
        signals: list[str] = []
        try:
            if not self._baseline_ready:
                self._establish_baseline()
                return signals

            # (a) model hash drift — compare against the PINNED path so a
            # resolver flip can't fabricate / mask a tamper signal.
            try:
                watched = self._watched_path or self._resolve_model_path()
                present = os.path.isfile(watched)
                cur = _sha256_file(watched)

                # The watched file appearing or disappearing is its own
                # condition (e.g. the active model.json being deleted to force
                # a fallback, or first appearing): flag it distinctly rather
                # than as a hash "change" so the operator sees what happened.
                if self._model_present is not None and present != self._model_present:
                    # A legitimate updater/rollback swap leaves the sidecar
                    # matching the now-present file; suppress only that case.
                    legit = present and cur is not None and cur == self._last_update_hash()
                    if not legit:
                        self._emit(
                            'tamper_model_presence_changed',
                            path=watched,
                            was_present=self._model_present,
                            now_present=present,
                        )
                        signals.append('tamper_model_presence_changed')
                    self._model_present = present
                    if present:
                        self._model_hash = cur

                if cur is not None and self._model_hash is not None and cur != self._model_hash:
                    # A model swap that matches the hash the updater/rollback
                    # recorded is operator-initiated, not tamper (Finding 7).
                    # Silently re-baseline to it instead of crying tamper
                    # every rollout.
                    #
                    # NOTE: the `model.last_update.sha256` sidecar is a LOCAL,
                    # agent-writable file — an attacker with write access to the
                    # state dir can forge it to make a malicious model swap look
                    # legitimate. This is a known residual: the robust fix is a
                    # signed update manifest verified against a pinned org public
                    # key (a backend redesign). Until then we (1) still suppress
                    # the matching-sidecar case to avoid rollout noise but (2)
                    # additionally flag an UNEXPECTED sidecar change below so a
                    # silent local forgery is at least observable.
                    if cur == self._last_update_hash():
                        self._model_hash = cur
                    else:
                        self._emit(
                            'tamper_model_changed',
                            path=watched,
                            expected=self._model_hash,
                            actual=cur,
                        )
                        signals.append('tamper_model_changed')
                        # Re-baseline to the new value so we alert once per
                        # change, not every tick after an unexpected swap.
                        self._model_hash = cur
            except Exception as e:
                # A persistently failing hash check used to be silently
                # swallowed, hiding (e.g.) a permission/IO fault that blinds
                # the whole tamper check. Surface it as a low-severity
                # diagnostic instead of `pass`.
                self._emit('tamper_check_error', check='model_hash', error=str(e))

            # (a.2) sidecar legitimacy: the local update sidecar changing
            # WITHOUT a corresponding install is suspicious (a forgery attempt
            # to pre-bless a future malicious swap). Flag the unexpected change;
            # see the NOTE above on why local-sidecar trust is fundamentally
            # forgeable.
            try:
                cur_sidecar = self._sidecar_value()
                if cur_sidecar != self._sidecar_hash:
                    # Only alert when the sidecar moved to a value that does NOT
                    # match the currently-active model (a normal install writes
                    # the sidecar to equal the freshly-installed model hash).
                    if (
                        cur_sidecar is not None
                        and self._model_hash is not None
                        and cur_sidecar != self._model_hash
                    ):
                        self._emit(
                            'tamper_update_sidecar_changed',
                            expected=self._sidecar_hash,
                            actual=cur_sidecar,
                        )
                        signals.append('tamper_update_sidecar_changed')
                    self._sidecar_hash = cur_sidecar
            except Exception:
                pass

            # (b) home / state dir permissions
            try:
                for d in (solen_home(), state_dir()):
                    if not self._dir_perms_ok(d):
                        # Debounce: emit once when a dir enters the loose state,
                        # then stay quiet until it's fixed (and re-arm so a
                        # later regression alerts again).
                        if d not in self._perms_alerted:
                            self._emit('tamper_perms', path=d, mode=self._mode_str(d))
                            signals.append('tamper_perms')
                            self._perms_alerted.add(d)
                    else:
                        self._perms_alerted.discard(d)
            except Exception:
                pass

            # (c) process start identity
            try:
                cur_pid = os.getpid()
                cur_euid = self._euid()
                if cur_pid != self._start_pid or cur_euid != self._start_euid:
                    self._emit(
                        'tamper_identity',
                        start_pid=self._start_pid,
                        cur_pid=cur_pid,
                        start_euid=self._start_euid,
                        cur_euid=cur_euid,
                    )
                    signals.append('tamper_identity')
                    self._start_pid = cur_pid
                    self._start_euid = cur_euid
            except Exception:
                pass
        except Exception:
            # The whole pass is best-effort; never propagate.
            return signals
        return signals

    @staticmethod
    def _dir_perms_ok(path: str) -> bool:
        """True if the dir is owner-only enough on POSIX (no group/other bits)."""
        if os.name != 'posix':
            return True
        try:
            mode = os.stat(path).st_mode & 0o777
        except OSError:
            # Can't stat — don't flag a phantom tamper signal.
            return True
        # Flag if any group/other permission bit is set.
        return (mode & 0o077) == 0

    @staticmethod
    def _mode_str(path: str) -> str:
        try:
            return oct(os.stat(path).st_mode & 0o777)
        except OSError:
            return '?'

    def run(self) -> None:
        while not self._stop.is_set():
            self.check_once()
            self._stop.wait(self.check_secs)

    def stop(self) -> None:
        self._stop.set()


__all__ = ['AgentWatchdog']
