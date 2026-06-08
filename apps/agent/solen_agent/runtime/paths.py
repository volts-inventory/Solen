"""Shared filesystem paths for the agent.

The agent persists three kinds of state under the user home directory:

* `~/.solen/` — the agent home; logs (`logs.jsonl`), config (`config.json`).
* `~/.solen/state/` — runtime state owned by the agent; model snapshots,
  enrollment identity, policy cache, durable queue.

Every module that needs one of these went through its own copy of the
`os.path.expanduser('~') + .solen` boilerplate, with subtly different
behavior around `chmod` and `makedirs`. Centralizing here keeps the
permission posture identical everywhere and makes a future relocation
(e.g. `$XDG_STATE_HOME`) a one-line change.
"""

from __future__ import annotations

import os


def solen_home() -> str:
    """Return `~/.solen`, creating it (mode `0o700` on POSIX) if missing."""
    d = os.path.join(os.path.expanduser('~'), '.solen')
    if not os.path.isdir(d):
        os.makedirs(d, exist_ok=True)
    if os.name == 'posix':
        try:
            os.chmod(d, 0o700)
        except OSError:
            pass
    return d


def state_dir() -> str:
    """Return `~/.solen/state`, creating it (mode `0o700` on POSIX) if missing."""
    d = os.path.join(solen_home(), 'state')
    if not os.path.isdir(d):
        os.makedirs(d, exist_ok=True)
    if os.name == 'posix':
        try:
            os.chmod(d, 0o700)
        except OSError:
            pass
    return d
