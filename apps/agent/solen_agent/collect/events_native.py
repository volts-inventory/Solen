"""Honest scaffolds for the native, platform-specific event sources.

These are the Windows and macOS analogues of the Linux netlink-connector source
in `events_linux.py`. Unlike that source, they CANNOT be implemented in pure
Python in this repository:

  * Windows ETW (Event Tracing for Windows) requires consuming kernel/userland
    providers through a native extension (a `TraceLogging`/`tdh`-backed C/Rust
    module) or the Microsoft-Windows-Kernel-Process provider via a privileged
    real-time session — neither buildable here.
  * macOS EndpointSecurity (ESF) requires a **signed system extension** with the
    `com.apple.developer.endpoint-security.client` entitlement, approved by the
    user and notarized by Apple. A pip-installable Python module cannot obtain
    that entitlement.

So these classes are deliberately NOT pretending to collect events. Each one:

  * logs ``event_source_unavailable`` with an honest reason on `start()`,
  * stays `is_available() == False` forever,
  * drains an all-zero window like `NullEventSource`.

They exist so the platform wiring and the `EventSource` interface are complete:
`build_event_source` can reference the right native source per platform, and a
future native extension drops in behind exactly this seam without touching the
loop. Until then every platform degrades to `SamplingEventSource`.
"""

from __future__ import annotations

from ..runtime import log
from .events import EventSource, _zero_summary


class _UnavailableNativeSource(EventSource):
    """Shared base for the native scaffolds: never collects, always zero.

    Subclasses set ``_platform`` / ``_api`` / ``_requires`` for an honest
    `event_source_unavailable` log line. This is intentionally not a working
    collector — see the module docstring.
    """

    _platform = 'unknown'
    _api = 'native'
    _requires = 'a native extension not buildable in pure Python here'

    def __init__(self) -> None:
        self._started = False

    def start(self) -> None:
        # Log once that the native tier is a documented stub, then stay
        # unavailable. Never raises into the caller.
        if not self._started:
            self._started = True
            log.log_event(
                {
                    'event': 'event_source_unavailable',
                    'reason': 'native_scaffold',
                    'platform': self._platform,
                    'api': self._api,
                    'requires': self._requires,
                }
            )

    def stop(self) -> None:
        self._started = False

    def is_available(self) -> bool:
        # Always False: a scaffold collects nothing.
        return False

    def drain_window(self) -> dict[str, float]:
        return _zero_summary()


class EtwEventSource(_UnavailableNativeSource):
    """Windows ETW scaffold.

    REQUIRES a native extension (a TraceLogging / `tdh`-backed module consuming
    the Microsoft-Windows-Kernel-Process provider over a real-time ETW session)
    that is not buildable in pure Python here. Documented stub: it logs and
    stays unavailable so the platform wiring is complete; it does NOT collect
    ETW events. `build_event_source` references it on Windows and then degrades
    to the sampler.
    """

    _platform = 'windows'
    _api = 'etw'
    _requires = 'a native ETW consumer extension (not buildable in pure Python)'


class EsfEventSource(_UnavailableNativeSource):
    """macOS EndpointSecurity (ESF) scaffold.

    REQUIRES a signed, notarized system extension holding the
    `com.apple.developer.endpoint-security.client` entitlement — not obtainable
    from a pip-installable Python module. Documented stub: it logs and stays
    unavailable so the platform wiring is complete; it does NOT collect ESF
    events. `build_event_source` references it on macOS and then degrades to the
    sampler.
    """

    _platform = 'darwin'
    _api = 'endpointsecurity'
    _requires = 'a signed EndpointSecurity system extension (not buildable here)'
