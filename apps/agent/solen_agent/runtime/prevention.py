"""Prevention hook seam — the documented place kernel enforcement attaches.

Real synchronous *exec* prevention on Linux now ships separately in
`runtime/fanotify.py` (`FanotifyExecGuard`): the kernel's fanotify
`FAN_OPEN_EXEC_PERM` event lets a userspace agent return a verdict *before*
`execve` runs, so a blocklisted binary is refused with `EPERM`. That is genuine
kernel-mediated prevention reachable from userspace (it needs `CAP_SYS_ADMIN`).

The remaining prevention surfaces this ABC covers — block a *specific running
pid* synchronously, drop a connection before the SYN leaves, isolate the host
at the packet level — still need deeper enforcement than a userspace agent has:

  * Linux  — an eBPF-LSM program or kernel module (an LSM hook returning
    `-EPERM`), or a netfilter/nftables hook for connections;
  * Windows — a minifilter (FS) / WFP callout (network) kernel driver;
  * macOS  — a signed EndpointSecurity system extension that returns an
    AUTH verdict.

For those, the honest response path remains asynchronous: the §5 operator probe
path (host isolation, process kill) acting *after* detection. This module is the
interface seam where a real kernel enforcer for them would attach.

The only real implementation here is `NoopPreventionHook`: it does NOT block.
It records an audit-style `prevention_would_block` event describing what a
kernel enforcer *would* have blocked, and returns `False` (nothing was
prevented). That keeps the call sites honest — a `True` return must always mean
"actually blocked", and today nothing can return `True`.
"""

from __future__ import annotations

from abc import ABC, abstractmethod
from typing import Any

from . import log


class PreventionHook(ABC):
    """Synchronous prevention interface.

    Each method returns `True` only if the action was *actually* prevented in
    kernel before it took effect. A userspace implementation can never honestly
    return `True`; see `NoopPreventionHook`.
    """

    @abstractmethod
    def block_exec(self, pid: int) -> bool:
        """Prevent the given pid from exec'ing. Returns True only if blocked."""

    @abstractmethod
    def block_connect(self, pid: int, dest: Any) -> bool:
        """Prevent the given pid's outbound connection. True only if blocked."""

    @abstractmethod
    def isolate_host(self) -> bool:
        """Synchronously isolate the host at the kernel/network layer.

        True only if isolation was actually enforced in kernel.
        """


class NoopPreventionHook(PreventionHook):
    """The only real (userspace) implementation: audits, never blocks.

    Every method logs an audit-style `prevention_would_block` event recording
    the action a kernel enforcer *would* have taken, then returns `False`
    because nothing was actually prevented. This is intentionally not theater:
    it is the honest seam documenting where kernel enforcement attaches.
    """

    def _audit(self, action: str, **details: Any) -> bool:
        record: dict[str, Any] = {
            'event': 'prevention_would_block',
            'action': action,
            'enforced': False,
            'reason': 'userspace_agent_no_kernel_enforcement',
        }
        record.update(details)
        try:
            log.log_event(record)
        except Exception:
            pass
        return False

    def block_exec(self, pid: int) -> bool:
        return self._audit('block_exec', pid=pid)

    def block_connect(self, pid: int, dest: Any) -> bool:
        return self._audit('block_connect', pid=pid, dest=dest)

    def isolate_host(self) -> bool:
        return self._audit('isolate_host')


__all__ = ['PreventionHook', 'NoopPreventionHook']
