"""Network-shape features.

Two complementary signals:

    external_listen_ports
        Count of LISTEN sockets bound to a non-loopback address. A
        clean dev box typically has 0; an attacker leaving a backdoor
        will show ≥1. (Loopback listeners are noisy — every Electron
        app, every dev server.)

    outbound_connections
        Count of ESTABLISHED outbound TCP connections to non-private
        IPs. Captures the rough beaconing surface; spikes correlate
        with C2 activity.

Both are best-effort — `psutil.net_connections()` requires elevated
privileges on macOS / Windows for system-wide visibility, but the
per-process fallback (used implicitly by psutil when not root) still
returns the agent's own connections plus anything the kernel exposes.
On a permissions-restricted host the calls return empty lists; we
report 0 instead of crashing.
"""

from __future__ import annotations

import ipaddress

import psutil

# Loopback prefix matching is duplicated here rather than relying on
# `ipaddress.ip_address(addr).is_loopback` because the latter raises
# for malformed strings, and `psutil` occasionally returns hostnames
# instead of dotted-quads on Windows. `fe80:` (link-local) is **not**
# treated as loopback — it's reachable from the LAN segment, so a
# link-local listener should still count as external.
_LOOPBACK_PREFIXES = ('127.', '::1')


def _unwrap(addr: str):
    """Parse `addr` to an ip_address, unwrapping IPv4-mapped IPv6
    (``::ffff:a.b.c.d``) to its IPv4 form so v4 and v4-mapped classify
    identically. Returns the ipaddress object or None when unparseable."""
    try:
        ip = ipaddress.ip_address(addr)
    except ValueError:
        return None
    mapped = getattr(ip, 'ipv4_mapped', None)
    if mapped is not None:
        return mapped
    return ip


def _is_loopback(addr: str | None) -> bool:
    if not addr:
        return True
    if addr.startswith(_LOOPBACK_PREFIXES):
        return True
    ip = _unwrap(addr)
    if ip is None:
        return False
    return ip.is_loopback


def _is_private_or_local(addr: str | None) -> bool:
    """Treat private RFC1918 / link-local / loopback / multicast as 'internal'.

    Fails closed: an unparseable address (psutil sometimes returns a
    hostname on Windows) is treated as **internal**, NOT external. We
    refuse to fabricate beacon counts from local name resolution.
    Operators who want hostname resolution can pre-resolve psutil's
    output themselves.
    """
    if not addr:
        return True
    ip = _unwrap(addr)
    if ip is None:
        return True  # fail-closed: don't count as external
    # Unwrapped so a ::ffff:10.0.0.1 classifies private exactly like 10.0.0.1.
    return ip.is_loopback or ip.is_private or ip.is_link_local or ip.is_multicast


_WILDCARD_BINDS = {'0.0.0.0', '::', ''}


def _normalize_listen_addr(addr: str | None) -> str:
    """Collapse IPv4 / IPv6 wildcard binds to a single token.

    On dual-stack hosts a single listener typically appears twice in
    `psutil.net_connections()` — once as `0.0.0.0:N` and once as
    `:::N`. Without normalization our count is 2x for every
    wildcard-bound service. We pick `*` as the canonical token; any
    real address flows through unchanged.
    """
    if not addr or addr in _WILDCARD_BINDS:
        return '*'
    return addr


def count_external_listen_ports() -> int:
    """LISTEN sockets bound to a non-loopback address."""
    try:
        conns = psutil.net_connections(kind='inet')
    except (PermissionError, psutil.AccessDenied, OSError):
        return 0
    except psutil.Error:
        return 0
    count = 0
    seen: set[tuple[str, int]] = set()
    for c in conns:
        if c.status != psutil.CONN_LISTEN:
            continue
        if not c.laddr:
            continue
        addr = getattr(c.laddr, 'ip', None) or getattr(c.laddr, 'host', None)
        port = getattr(c.laddr, 'port', None)
        if not port:
            continue
        if _is_loopback(addr):
            continue
        # Wildcard binds (0.0.0.0 / ::) collapse to a single canonical
        # token so dual-stack listeners aren't double-counted.
        key = (_normalize_listen_addr(addr), int(port))
        if key in seen:
            continue
        seen.add(key)
        count += 1
    return count


def count_outbound_connections() -> int:
    """ESTABLISHED outbound TCP connections to non-private endpoints."""
    try:
        conns = psutil.net_connections(kind='tcp')
    except (PermissionError, psutil.AccessDenied, OSError):
        return 0
    except psutil.Error:
        return 0
    count = 0
    for c in conns:
        if c.status != psutil.CONN_ESTABLISHED:
            continue
        if not c.raddr:
            continue
        rip = getattr(c.raddr, 'ip', None) or getattr(c.raddr, 'host', None)
        if _is_private_or_local(rip):
            continue
        count += 1
    return count
