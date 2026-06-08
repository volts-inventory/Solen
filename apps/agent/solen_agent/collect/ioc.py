"""IOC matcher — observed host artifacts vs. a locally-cached threat-intel set.

Real EDR pivots known-bad indicators (file hashes, C2 domains/IPs) against
what's actually running. This module loads a small JSON cache of indicators
(populated out-of-band by the control plane / a feed exporter) and matches it
against the live process table and active outbound connections.

The cache lives at ``~/.solen/iocs.json`` and has shape::

    {
      "sha256": ["<hex>", ...],
      "domains": ["evil.example", ...],
      "ips": ["203.0.113.5", ...],
      "meta": {"<indicator>": {"severity": "...", "mitre": "...", "desc": "..."}},
      "enforce": {"sha256": ["<hex>", ...]}
    }

The optional ``enforce`` subset is the operator-promoted set of indicators
that drive synchronous exec *blocking* (see runtime/fanotify). Importing a
feed lights up detection; only promotion lands a hash in ``enforce.sha256``.

`load_iocs(path=None)` returns ``{}`` (a no-op set) whenever the file is
absent or malformed, so a host with no feed simply produces no IOC findings.

`match_iocs(processes, connections, iocs, *, hash_cap=40)`:

  * hashes a bounded, deduped sample of process ``exe`` paths (sha256,
    streamed in chunks, unreadable files skipped) and matches the digests
    against ``iocs['sha256']``. Likely-suspicious paths (world-writable /
    temp / staging dirs, realpath-resolved) are hashed first so a burst of
    decoy processes can't push a staged payload past the cap;
  * matches active outbound remote IPs (rows you pass in) against
    ``iocs['ips']``, normalizing both sides (IPv6 compression, IPv4-mapped)
    so non-canonical feed entries still match;
  * matches ``iocs['domains']`` against hostname tokens found in process
    cmdlines (best-effort — see the caveat below).

**Domain caveat.** There is no DNS/hostname telemetry: connection rows carry
only a resolved ``raddr_ip``, not the hostname asked for. Domain indicators
are therefore matched only against hostnames that literally appear in a
process cmdline (e.g. ``curl https://evil.example/x``). A domain reached via a
resolved IP / config file / env var is NOT matched today; closing that gap
needs a DNS collector that isn't built yet.

All halves are defensive and bounded. Default MITRE tags: hash hits map to
T1105 (Ingress Tool Transfer — a known-bad binary on disk), IP and domain hits
to T1071 (Application Layer Protocol — C2). `meta` overrides severity / mitre /
desc per indicator when present.
"""

from __future__ import annotations

import hashlib
import ipaddress
import json
import os
import re
from typing import Any
from urllib.parse import urlsplit

from ..runtime.paths import solen_home

# Streamed-hash chunk size and the largest file we'll bother hashing. A
# 256 MiB cap keeps a single huge exe from stalling the tick; real malware is
# far smaller and a legit multi-hundred-MB binary is rarely the IOC of
# interest.
_HASH_CHUNK = 1 << 16  # 64 KiB
_MAX_HASH_BYTES = 256 * 1024 * 1024

_DEFAULT_HASH_MITRE = 'T1105'
_DEFAULT_IP_MITRE = 'T1071'
_DEFAULT_DOMAIN_MITRE = 'T1071'
_DEFAULT_SEVERITY = 'high'

# Extract hostname-looking tokens from a process cmdline so domain IOCs have a
# real (if best-effort) signal to match against — see `match_iocs`. Matches
# bare hostnames and the host portion of URLs. Bounded; not a full URL parser.
_HOST_TOKEN = re.compile(
    r'(?:https?://)?(?:[a-z0-9-]+\.)+[a-z]{2,}', re.IGNORECASE
)
# Cap cmdline tokens scanned per process so a pathological argv can't blow the
# per-tick budget.
_MAX_CMDLINE_HOSTS = 64

# Executable directories an attacker stages from. An exe under one of these is
# hashed BEFORE benign processes so a burst of decoy processes can't push the
# real payload past `hash_cap` (it would otherwise never be hashed).
_SUSPICIOUS_EXEC_DIRS: tuple[str, ...] = (
    '/tmp/', '/var/tmp/', '/dev/shm/', '/run/shm/', '/private/tmp/',
)


def _ioc_path(path: str | None) -> str:
    if path:
        return path
    return os.path.join(solen_home(), 'iocs.json')


def load_iocs(path: str | None = None) -> dict[str, Any]:
    """Load the IOC cache. Returns ``{}`` when absent or malformed.

    The shape is normalized so callers can assume ``sha256`` / ``domains`` /
    ``ips`` are present sets (lower-cased), ``meta`` is a dict, and
    ``enforce`` is ``{'sha256': <lower-cased set>}`` (the operator-promoted
    subset that drives exec blocking). A malformed file is treated as "no
    indicators" — never a fatal error.
    """
    p = _ioc_path(path)
    if not os.path.isfile(p):
        return {}
    try:
        with open(p, encoding='utf-8') as f:
            data = json.load(f)
    except (OSError, json.JSONDecodeError, ValueError):
        return {}
    if not isinstance(data, dict):
        return {}

    def _str_set(key: str) -> set[str]:
        raw = data.get(key)
        if not isinstance(raw, list):
            return set()
        out: set[str] = set()
        for item in raw:
            if isinstance(item, str) and item.strip():
                out.add(item.strip().lower())
        return out

    meta_raw = data.get('meta')
    meta = meta_raw if isinstance(meta_raw, dict) else {}

    # Preserve the operator-promoted `enforce` subset so the prevention path
    # (runtime/loop._prevention_blocklist) can read `enforce.sha256`. Robust to
    # a missing / malformed `enforce` section: produce an empty set rather than
    # dropping the key (a dropped key silently disables hash-based exec
    # blocking). Hashes are lower-cased to match the matcher / blocklist.
    enforce_raw = data.get('enforce')
    enforce_sha: set[str] = set()
    if isinstance(enforce_raw, dict):
        sha_raw = enforce_raw.get('sha256')
        if isinstance(sha_raw, list):
            for item in sha_raw:
                if isinstance(item, str) and item.strip():
                    enforce_sha.add(item.strip().lower())

    return {
        'sha256': _str_set('sha256'),
        'domains': _str_set('domains'),
        'ips': _str_set('ips'),
        'meta': meta,
        'enforce': {'sha256': enforce_sha},
    }


def _meta_for(iocs: dict[str, Any], value: str, default_mitre: str) -> dict[str, str]:
    """Resolve per-indicator severity / mitre / desc from `meta`, with defaults.

    `meta` keys may be cased differently from the normalized indicator, so we
    try both the raw value and its lower-cased form. The description is read
    from either `desc` or the backend feed's `description` key.
    """
    meta = iocs.get('meta') or {}
    entry = meta.get(value) or meta.get(value.lower()) or {}
    if not isinstance(entry, dict):
        entry = {}
    # The backend feed (`api/iocs._build_feed`) writes the per-indicator
    # description under the key `description`; older / hand-rolled caches use
    # `desc`. Accept either so the description actually attaches to the finding
    # (reading only `desc` silently dropped every backend-supplied description).
    return {
        'severity': str(entry.get('severity') or _DEFAULT_SEVERITY),
        'mitre': str(entry.get('mitre') or default_mitre),
        'desc': str(entry.get('desc') or entry.get('description') or ''),
    }


def _hash_fd(fd: int) -> str | None:
    """sha256 the inode behind an open fd. Honors `_MAX_HASH_BYTES`. None on err."""
    try:
        st = os.fstat(fd)
    except OSError:
        return None
    if st.st_size > _MAX_HASH_BYTES:
        return None
    h = hashlib.sha256()
    try:
        while True:
            chunk = os.read(fd, _HASH_CHUNK)
            if not chunk:
                break
            h.update(chunk)
    except OSError:
        return None
    return h.hexdigest()


def _hash_file(path: str) -> str | None:
    """sha256 a file, streamed. Returns the hex digest or None on any error.

    Opens once and hashes that fd's inode (no size-then-reopen TOCTOU).
    """
    try:
        fd = os.open(path, os.O_RDONLY)
    except OSError:
        return None
    try:
        return _hash_fd(fd)
    finally:
        os.close(fd)


def _hash_exe(pid: Any, exe: str) -> str | None:
    """Hash a process's executable.

    On Linux, prefer ``/proc/<pid>/exe`` (a kernel-maintained symlink to the
    exact inode the process is running) over re-opening the `exe` path string:
    re-opening the path is a TOCTOU window where an attacker can swap the file
    between enumeration and hashing. Opening ``/proc/<pid>/exe`` follows the
    kernel link to the real inode even if the on-disk path was since replaced or
    unlinked. Falls back to the path where /proc is unavailable (non-Linux) or
    the pid is missing.
    """
    if pid is not None and os.path.isdir('/proc'):
        proc_exe = f'/proc/{pid}/exe'
        try:
            fd = os.open(proc_exe, os.O_RDONLY)
        except OSError:
            fd = None
        if fd is not None:
            try:
                return _hash_fd(fd)
            finally:
                os.close(fd)
    return _hash_file(exe)


def _exec_priority(exe: str) -> int:
    """Sort key: 0 == likely-suspicious (hash first), 1 == benign.

    A binary executing from a world-writable / temp / staging dir is hashed
    before ordinary processes so an attacker can't bury their payload behind
    `hash_cap` benign decoy processes (process-iteration order is attacker-
    influenceable). Resolved with realpath so symlink/`..` tricks don't dodge
    the prefix check.
    """
    try:
        npath = os.path.realpath(exe).replace('\\', '/').lower()
    except Exception:
        npath = exe.replace('\\', '/').lower()
    if any(npath.startswith(d) for d in _SUSPICIOUS_EXEC_DIRS):
        return 0
    return 1


def _normalize_ip(value: str) -> str:
    """Canonicalize an IP string for comparison.

    Normalizes IPv6 compression and unwraps IPv4-mapped (``::ffff:a.b.c.d``)
    forms so non-canonical feed entries still match the observed address.
    Falls back to the lower-cased string for unparseable values.
    """
    try:
        addr = ipaddress.ip_address(value.strip())
    except ValueError:
        return value.strip().lower()
    mapped = getattr(addr, 'ipv4_mapped', None)
    if mapped is not None:
        return str(mapped)
    return str(addr)


def _host_from_token(token: str) -> str | None:
    """Extract the TRUE host from a single cmdline token, or None.

    Uses `urllib.parse` for URL-shaped tokens so userinfo and port are stripped
    via `hostname` — the naive greedy regex matched `good.tld` inside
    ``http://good.tld@evil.example/`` and missed the real host `evil.example`.
    For bare (non-URL) tokens, fall back to the hostname regex.
    """
    token = token.strip()
    if not token:
        return None
    # A scheme-bearing token (or a scheme-relative `//host/...`): let urlsplit
    # pull the real authority, then `.hostname` drops userinfo + port and
    # lowercases.
    if '://' in token or token.startswith('//'):
        try:
            parts = urlsplit(token if '://' in token else 'scheme:' + token)
        except ValueError:
            return None
        host = parts.hostname
        if host:
            return host.lower()
        return None
    # A bare `user@host:port` form (e.g. scp/ssh target) — strip userinfo/port.
    candidate = token
    if '@' in candidate:
        candidate = candidate.rsplit('@', 1)[-1]
    # Drop a :port suffix (but not part of an IPv6 literal, which we don't
    # domain-match anyway). Only strip the post-`:` part when it's an all-digit
    # port — otherwise a Windows-style `C:\path` or any `label:thing` token
    # would inject a spurious single-label host (`c` / `label`) into matching.
    if candidate.count(':') == 1:
        head, _, tail = candidate.partition(':')
        if tail.isdigit():
            candidate = head
    m = _HOST_TOKEN.fullmatch(candidate)
    if m:
        return candidate.lower()
    # Token may embed a host (e.g. `--url=evil.example`); scan for the first
    # hostname-looking run as a last resort.
    m = _HOST_TOKEN.search(candidate)
    if m:
        return m.group(0).lower()
    return None


def _hosts_in_cmdline(cmdline: Any) -> set[str]:
    """Extract lower-cased hostname tokens from a process cmdline.

    `cmdline` is the list (or string) from `collector.list_processes()`. We
    tokenize and parse each token with `urllib.parse` so a domain IOC matches
    the *true* host of e.g. ``curl https://evil.example/payload`` and is not
    fooled by URL userinfo (``http://good.tld@evil.example/`` → `evil.example`,
    not `good.tld`) or a `:port` suffix. Bounded and defensive; returns an empty
    set on anything unparseable.
    """
    if isinstance(cmdline, (list, tuple)):
        tokens = [str(p) for p in cmdline]
    elif isinstance(cmdline, str):
        tokens = cmdline.split()
    else:
        return set()
    hosts: set[str] = set()
    for token in tokens:
        host = _host_from_token(token)
        if host:
            hosts.add(host)
        if len(hosts) >= _MAX_CMDLINE_HOSTS:
            break
    return hosts


def _domain_matches(host: str, bad_domains: set[str]) -> str | None:
    """Return the matched bad domain if `host` is it or a subdomain of it."""
    host = host.rstrip('.')
    for bad in bad_domains:
        if host == bad or host.endswith('.' + bad):
            return bad
    return None


def match_iocs(
    processes: list[dict[str, Any]] | None,
    connections: list[dict[str, Any]] | None,
    iocs: dict[str, Any] | None,
    *,
    hash_cap: int = 40,
) -> list[dict[str, Any]]:
    """Match observed artifacts against the IOC set.

    `processes` is `collector.list_processes()` output (we read ``exe`` /
    ``pid`` / ``cmdline``). `connections` is a list of rows with at least a ``raddr_ip``
    (and optional ``pid``) — the snapshot the orchestrator gathers from
    `psutil.net_connections`. `iocs` is `load_iocs()` output.

    Returns findings::

        {'indicator_type', 'value', 'pid'?, 'mitre', 'severity', 'desc'?}

    Never raises; bounded by `hash_cap` distinct exe paths.
    """
    iocs = iocs or {}
    if not iocs:
        return []
    procs = processes or []
    conns = connections or []

    findings: list[dict[str, Any]] = []

    # --- hash matches -------------------------------------------------------
    bad_hashes = iocs.get('sha256') or set()
    if bad_hashes:
        # Dedupe exe paths, then order likely-suspicious (temp/world-writable)
        # paths first so they're inside the `hash_cap` budget even when many
        # benign processes precede them in iteration order. Stable sort keeps
        # original order within each priority bucket.
        candidates: list[tuple[Any, str]] = []
        seen_paths: set[str] = set()
        for proc in procs:
            try:
                exe = proc.get('exe')
            except Exception:
                continue
            if not exe or not isinstance(exe, str):
                continue
            if exe in seen_paths:
                continue
            seen_paths.add(exe)
            candidates.append((proc, exe))
        candidates.sort(key=lambda pe: _exec_priority(pe[1]))

        for proc, exe in candidates[:hash_cap]:
            digest = _hash_exe(proc.get('pid'), exe)
            if not digest:
                continue
            if digest.lower() in bad_hashes:
                meta = _meta_for(iocs, digest, _DEFAULT_HASH_MITRE)
                finding: dict[str, Any] = {
                    'indicator_type': 'sha256',
                    'value': digest,
                    'pid': proc.get('pid'),
                    'path': exe,
                    'mitre': meta['mitre'],
                    'severity': meta['severity'],
                }
                if meta['desc']:
                    finding['desc'] = meta['desc']
                findings.append(finding)

    # --- outbound IP matches ------------------------------------------------
    bad_ips = iocs.get('ips') or set()
    if bad_ips:
        # Normalize feed IPs once so non-canonical IPv6 / IPv4-mapped feed
        # entries match the canonical observed address. Unparseable entries
        # fall back to their lower-cased string form.
        norm_bad_ips = {_normalize_ip(b) for b in bad_ips}
        for conn in conns:
            try:
                ip = conn.get('raddr_ip')
            except Exception:
                continue
            if not ip or not isinstance(ip, str):
                continue
            if _normalize_ip(ip) in norm_bad_ips:
                meta = _meta_for(iocs, ip, _DEFAULT_IP_MITRE)
                finding = {
                    'indicator_type': 'ip',
                    'value': ip,
                    'pid': conn.get('pid'),
                    'mitre': meta['mitre'],
                    'severity': meta['severity'],
                }
                if meta['desc']:
                    finding['desc'] = meta['desc']
                findings.append(finding)

    # --- domain matches -----------------------------------------------------
    # Domain indicators have NO dedicated, reliable telemetry: connection rows
    # carry only `raddr_ip` (a resolved IP, not the hostname the process asked
    # for), and the agent does not run a DNS collector. We therefore do a real
    # best-effort match against hostname tokens present in process cmdlines
    # (e.g. `curl https://evil.example/x`, `nslookup evil.example`). This is
    # genuinely partial: a domain contacted via a resolved IP, a config file,
    # or an env var is NOT seen here. Closing that gap requires DNS / hostname
    # telemetry not yet collected — until then, domains contacted outside the
    # cmdline are silently missed, and no other code path implies otherwise.
    bad_domains = iocs.get('domains') or set()
    if bad_domains:
        for proc in procs:
            try:
                cmdline = proc.get('cmdline')
            except Exception:
                continue
            for host in _hosts_in_cmdline(cmdline):
                matched = _domain_matches(host, bad_domains)
                if not matched:
                    continue
                meta = _meta_for(iocs, matched, _DEFAULT_DOMAIN_MITRE)
                finding = {
                    'indicator_type': 'domain',
                    'value': matched,
                    'pid': proc.get('pid'),
                    'observed_host': host,
                    'mitre': meta['mitre'],
                    'severity': meta['severity'],
                }
                if meta['desc']:
                    finding['desc'] = meta['desc']
                findings.append(finding)

    return findings


__all__ = ['load_iocs', 'match_iocs']
