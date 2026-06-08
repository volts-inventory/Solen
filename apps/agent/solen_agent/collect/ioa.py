"""Indicator-of-Attack (IOA) rules engine — MITRE ATT&CK-mapped.

Unlike the model (which scores a host's *posture* from aggregate features),
the IOA engine is a stateless rule set that looks at the *current* process
table, the suspicious parent→child edges, and the between-tick event summary,
and emits one high-confidence finding per matched indicator.

Each rule is:

  * **MITRE-tagged** — every finding carries a `mitre_technique` (e.g.
    ``T1059.001``) and `mitre_tactic` (e.g. ``Execution``) so findings line up
    with the ATT&CK matrix the SOC already pivots on.
  * **defensive** — a rule operates only on the data passed in (no psutil
    calls), wraps its body so a single malformed process dict can never raise
    into the loop, and skips rather than throws on bad input.
  * **low-false-positive** — rules key on path/lineage/cmdline shapes that are
    almost never benign (Office spawning a shell, certutil fetching a URL, an
    executable running from /dev/shm), not on raw name substrings.

`run_ioa(processes, tree_pairs, event_summary)` returns a list of
:class:`IOAFinding`. `processes` is the `collector.list_processes()` shape:
dicts with ``pid``/``ppid``/``name``/``exe``/``cmdline``/``username``. The
``ppid`` field lets the server→shell rule (IOA-007) reconstruct lineage from
pids; the Office→shell rule (IOA-001) additionally consumes the pre-computed
`tree_pairs` count.
"""

from __future__ import annotations

import os
import re
from dataclasses import dataclass, field
from typing import Any

from .process_tree import (
    SHELL_LIKE_NAMES,
    _norm_name,
)

# Server / database daemons whose children should never be an interactive
# shell — a shell descended from one of these is a classic webshell /
# post-exploitation tell (T1505.003 web shell, T1059 command execution).
_SERVER_PARENT_NAMES: frozenset[str] = frozenset(
    {
        'nginx',
        'httpd',
        'apache2',
        'mysqld',
        'postgres',
        'php-fpm',
        'tomcat',
        'java',
        'node',
    }
)

# Directories from which a legitimate, packaged binary essentially never
# executes. Running from here is a strong staging / drop-and-run signal.
_WORLD_WRITABLE_EXEC_DIRS: tuple[str, ...] = (
    '/tmp/',
    '/var/tmp/',
    '/dev/shm/',
    '/run/shm/',
    '/private/tmp/',
)

# System-binary basenames an attacker likes to impersonate. A process with one
# of these names running from outside a canonical system dir is a masquerade.
_SYSTEM_BINARY_NAMES: frozenset[str] = frozenset(
    {
        'sshd', 'systemd', 'init', 'cron', 'crond', 'bash', 'sh', 'launchd',
        'syslogd', 'dbus-daemon', 'getty', 'agetty', 'udevd',
        'svchost.exe', 'services.exe', 'lsass.exe', 'winlogon.exe',
        'csrss.exe', 'smss.exe', 'explorer.exe', 'spoolsv.exe', 'taskhostw.exe',
    }
)

# Trusted system-binary directories for the masquerade check (IOA-006).
# `/usr/local/bin`, `/usr/local/sbin`, and the broad `c:/windows/` are
# deliberately EXCLUDED: they're operator-/world-writable (and `c:\windows\`
# hosts writable subdirs like `temp\`, `tasks\`, `tracing\`), so treating them
# as authoritative would let an attacker drop a fake `sshd`/`svchost.exe` there
# and dodge the rule. Only genuine system-binary dirs are trusted; the
# world-writable exec check (IOA-005) still covers public dirs.
_MASQUERADE_TRUSTED_DIR_PREFIXES: tuple[str, ...] = (
    '/bin/', '/sbin/', '/usr/bin/', '/usr/sbin/',
    '/lib/', '/usr/lib/', '/system/',
    'c:/windows/system32/', 'c:/windows/syswow64/',
)

# Canonical full paths for system binaries that legitimately live OUTSIDE the
# trusted dirs above (e.g. `explorer.exe` runs from the Windows root, not
# system32). Matched EXACTLY so the writable root dir itself is never broadly
# trusted — without this, dropping `c:/windows/` from the prefixes would
# false-positive on every host's real `c:\windows\explorer.exe`.
_MASQUERADE_TRUSTED_EXACT_PATHS: frozenset[str] = frozenset(
    {
        'c:/windows/explorer.exe',
    }
)

# World-writable leaves nested UNDER an otherwise-trusted prefix, so the prefix
# test alone would wrongly trust them. A binary here is NOT trusted — these are
# classic unprivileged-writable masquerade / DLL-drop spots under system32.
_MASQUERADE_WRITABLE_LEAF_PREFIXES: tuple[str, ...] = (
    'c:/windows/system32/spool/drivers/color/',
    'c:/windows/system32/tasks/',
    'c:/windows/system32/com/dmp/',
    'c:/windows/system32/microsoft/crypto/rsa/machinekeys/',
    'c:/windows/syswow64/tasks/',
)

# --- cmdline indicator patterns (matched against the joined, lowercased
# cmdline). Each maps to a deobfuscation / fetch-and-exec technique. ---------
# PowerShell accepts any unambiguous prefix of -encodedcommand (-e, -en, -enc,
# -encod...) plus the -ec shorthand. The naive `-e(?:c|n..)?\b` was a false-
# positive / alert-flood vector: it also matched a bare `-e` and the `-e` prefix
# of `-ExecutionPolicy` (because `\b` sits at the `e|E` boundary inside the
# longer word). We instead require the encoded-command token to be a STANDALONE
# parameter — preceded by whitespace/start and a `-`/`/`, NOT followed by more
# letters that would spell a different parameter (e.g. -ExecutionPolicy) — and
# immediately followed by a base64-looking argument (≥16 chars of the base64
# alphabet). That's the actual shape of `-enc <blob>`, not `-e <script.ps1>`.
_B64_ARG = r'[A-Za-z0-9+/=]{8,}'
_ENCODED_PS_PATTERNS = [
    re.compile(
        r'(?:^|\s)[-/]e(?:c|n(?:c(?:od(?:ed(?:command)?)?)?)?)?'
        r'\s+' + _B64_ARG,
        re.IGNORECASE,
    ),
    re.compile(r'frombase64string'),
    re.compile(r'\biex\b'),
    re.compile(r'invoke-expression'),
]
_DEOBF_SHELL_PATTERNS = [
    re.compile(r'base64\b[^|]*-d[^|]*\|\s*(?:sh|bash)\b'),
    re.compile(r'\becho\b[^|]*\|\s*base64\b[^|]*-d'),
]
_LOLBIN_FETCH_PATTERNS = [
    re.compile(r'certutil\b[^\n]*-urlcache'),
    re.compile(r'certutil\b[^\n]*-(?:decode|encode)'),
    re.compile(r'bitsadmin\b[^\n]*/transfer'),
    re.compile(r'(?:curl|wget)\b[^|]*\|\s*(?:sh|bash)\b'),
]

# Thresholds for the event-window heuristics.
_SHORT_LIVED_BURST_THRESHOLD = 15.0
_NEW_OUTBOUND_FANOUT_THRESHOLD = 20.0

# Bound how many processes a single IOA pass inspects.
_MAX_PROCS = 4000
# Cap cmdline snippets stored as evidence so a pathological argv can't bloat
# the alert payload.
_EVIDENCE_CMDLINE_CHARS = 240


@dataclass
class IOAFinding:
    """A single matched Indicator-of-Attack, mapped to MITRE ATT&CK."""

    rule_id: str
    name: str
    mitre_technique: str
    mitre_tactic: str
    severity: str  # 'medium' | 'high' | 'critical'
    evidence: dict[str, Any] = field(default_factory=dict)


def _basename(path: str | None) -> str:
    if not path:
        return ''
    return path.rsplit('/', 1)[-1].rsplit('\\', 1)[-1].strip().lower()


def _norm_path(path: str | None) -> str:
    if not path:
        return ''
    return path.replace('\\', '/').lower()


def _resolved_norm_path(path: str | None) -> str:
    """Normalize after resolving symlinks / `..` so a symlinked dir or a
    ``/tmp/../usr`` style path can't dodge the world-writable / system-dir
    prefix checks. Falls back to plain normalization if realpath fails."""
    if not path:
        return ''
    try:
        resolved = os.path.realpath(path)
    except Exception:
        resolved = path
    return resolved.replace('\\', '/').lower()


def _cmdline_str(proc: dict[str, Any]) -> str:
    parts = proc.get('cmdline') or []
    try:
        return ' '.join(str(p) for p in parts)
    except Exception:
        return ''


_WS_RE = re.compile(r'\s+')


def _norm_cmd(proc: dict[str, Any]) -> str:
    """Deobfuscate-then-lowercase a cmdline for indicator matching.

    Trivial shell/PowerShell obfuscation breaks naive regexes: ``cert^util``,
    ``-e`nc``, and quote/concat token-splitting (``'cert'util``) all evade a
    literal pattern. We strip the line-continuation / escape characters (``^``
    and backtick) and the single/double quotes commonly used to split tokens,
    then collapse whitespace. This is a matching-only normalization; the raw
    cmdline is still what we store as evidence.
    """
    raw = _cmdline_str(proc)
    if not raw:
        return ''
    stripped = raw.translate({ord('^'): None, ord('`'): None,
                              ord('"'): None, ord("'"): None})
    return _WS_RE.sub(' ', stripped).strip().lower()


def _snippet(text: str) -> str:
    return text[:_EVIDENCE_CMDLINE_CHARS]


def _in_masquerade_trusted_dir(npath: str) -> bool:
    """Whether a resolved, normalized exe path is a trusted system location for
    the masquerade check. Excludes operator-/world-writable dirs — both those
    outside the trusted prefixes and writable leaves nested *under* them (e.g.
    `system32\\spool\\drivers\\color`) — so a binary dropped in a writable spot
    is never treated as authoritative. A small allowlist of exact canonical
    paths covers system binaries that legitimately live in a writable root
    (e.g. `explorer.exe`)."""
    if npath in _MASQUERADE_TRUSTED_EXACT_PATHS:
        return True
    if any(npath.startswith(p) for p in _MASQUERADE_WRITABLE_LEAF_PREFIXES):
        return False
    return any(npath.startswith(p) for p in _MASQUERADE_TRUSTED_DIR_PREFIXES)


def run_ioa(
    processes: list[dict[str, Any]] | None,
    tree_pairs: int,
    event_summary: dict[str, Any] | None,
) -> list[IOAFinding]:
    """Evaluate every IOA rule against the supplied host snapshot.

    `processes` is the `collector.list_processes()` output. `tree_pairs` is the
    pre-computed `count_suspicious_parent_child_pairs()` value. `event_summary`
    is the between-tick window summary (`evt_*` keys). Never raises; a rule that
    blows up is skipped.
    """
    processes = processes or []
    event_summary = event_summary or {}
    findings: list[IOAFinding] = []

    for rule in _RULES:
        try:
            findings.extend(rule(processes, tree_pairs, event_summary))
        except Exception:
            # A rule must never break the engine; skip and continue.
            continue
    return findings


# --------------------------------------------------------------------------
# Per-process rules. Each yields zero or more findings.
# --------------------------------------------------------------------------

def _rule_office_spawns_shell(
    processes: list[dict[str, Any]],
    tree_pairs: int,
    _event_summary: dict[str, Any],
) -> list[IOAFinding]:
    """T1059 Execution — an Office/browser/mail process spawned a shell.

    Uses the pre-computed `tree_pairs` (SUSPICIOUS_PARENT_NAMES →
    SHELL_LIKE_NAMES lineage) so we don't re-derive the process graph here.
    `list_processes()` has no ppid, so this is the authoritative lineage
    signal. A non-zero count is almost never benign (a Word macro launching
    powershell).
    """
    if not tree_pairs or tree_pairs <= 0:
        return []
    return [
        IOAFinding(
            rule_id='IOA-001',
            name='Office/browser/mail process spawned a shell or interpreter',
            mitre_technique='T1059',
            mitre_tactic='Execution',
            severity='high',
            evidence={'suspicious_parent_child_pairs': int(tree_pairs)},
        )
    ]


def _rule_encoded_powershell(
    processes: list[dict[str, Any]],
    _tree_pairs: int,
    _event_summary: dict[str, Any],
) -> list[IOAFinding]:
    """T1059.001 / T1140 — encoded or in-memory PowerShell execution.

    `-enc`, `FromBase64String`, `IEX`, `Invoke-Expression` on a powershell/pwsh
    cmdline. These are the canonical obfuscated-PowerShell tells.
    """
    out: list[IOAFinding] = []
    for proc in processes[:_MAX_PROCS]:
        try:
            name = _basename(proc.get('name')) or _basename(proc.get('exe'))
            cmd = _norm_cmd(proc)
            if not cmd:
                continue
            is_ps = 'powershell' in name or 'pwsh' in name or 'powershell' in cmd
            if not is_ps:
                continue
            if any(pat.search(cmd) for pat in _ENCODED_PS_PATTERNS):
                out.append(
                    IOAFinding(
                        rule_id='IOA-002',
                        name='Encoded / in-memory PowerShell execution',
                        mitre_technique='T1059.001',
                        mitre_tactic='Execution',
                        severity='high',
                        evidence={
                            'pid': proc.get('pid'),
                            'cmdline': _snippet(_cmdline_str(proc)),
                        },
                    )
                )
        except Exception:
            continue
    return out


def _rule_deobfuscate_pipe_to_shell(
    processes: list[dict[str, Any]],
    _tree_pairs: int,
    _event_summary: dict[str, Any],
) -> list[IOAFinding]:
    """T1140 Deobfuscate/Decode — `base64 -d | sh` style decode-and-run."""
    out: list[IOAFinding] = []
    for proc in processes[:_MAX_PROCS]:
        try:
            cmd = _norm_cmd(proc)
            if not cmd:
                continue
            if any(pat.search(cmd) for pat in _DEOBF_SHELL_PATTERNS):
                out.append(
                    IOAFinding(
                        rule_id='IOA-003',
                        name='Base64 decode piped to a shell',
                        mitre_technique='T1140',
                        mitre_tactic='Defense Evasion',
                        severity='high',
                        evidence={
                            'pid': proc.get('pid'),
                            'cmdline': _snippet(_cmdline_str(proc)),
                        },
                    )
                )
        except Exception:
            continue
    return out


def _rule_lolbin_network_fetch(
    processes: list[dict[str, Any]],
    _tree_pairs: int,
    _event_summary: dict[str, Any],
) -> list[IOAFinding]:
    """T1105 Ingress Tool Transfer — LOLBin fetch (certutil/bitsadmin/curl|sh)."""
    out: list[IOAFinding] = []
    for proc in processes[:_MAX_PROCS]:
        try:
            cmd = _norm_cmd(proc)
            if not cmd:
                continue
            if any(pat.search(cmd) for pat in _LOLBIN_FETCH_PATTERNS):
                out.append(
                    IOAFinding(
                        rule_id='IOA-004',
                        name='LOLBin network fetch / ingress tool transfer',
                        mitre_technique='T1105',
                        mitre_tactic='Command and Control',
                        severity='high',
                        evidence={
                            'pid': proc.get('pid'),
                            'cmdline': _snippet(_cmdline_str(proc)),
                        },
                    )
                )
        except Exception:
            continue
    return out


def _rule_exec_from_world_writable(
    processes: list[dict[str, Any]],
    _tree_pairs: int,
    _event_summary: dict[str, Any],
) -> list[IOAFinding]:
    """T1036 / T1059 — execution from a world-writable / temp / /dev/shm path.

    A packaged binary essentially never executes from /tmp, /var/tmp, or
    /dev/shm; doing so is a strong staging-and-run signal.
    """
    out: list[IOAFinding] = []
    for proc in processes[:_MAX_PROCS]:
        try:
            exe = proc.get('exe')
            if not exe:
                continue
            npath = _resolved_norm_path(exe)
            if any(npath.startswith(d) for d in _WORLD_WRITABLE_EXEC_DIRS):
                out.append(
                    IOAFinding(
                        rule_id='IOA-005',
                        name='Process executing from a world-writable / temp path',
                        mitre_technique='T1036',
                        mitre_tactic='Defense Evasion',
                        severity='medium',
                        evidence={
                            'pid': proc.get('pid'),
                            'exe': exe,
                            'name': proc.get('name'),
                        },
                    )
                )
        except Exception:
            continue
    return out


def _rule_masquerade_system_binary(
    processes: list[dict[str, Any]],
    _tree_pairs: int,
    _event_summary: dict[str, Any],
) -> list[IOAFinding]:
    """T1036.005 Masquerading — system-binary name running from a non-system path.

    Two masquerade shapes are flagged for a system-binary name:

      * the `exe` lives outside a *trusted* system dir (e.g. an executable
        called `sshd` whose `exe` is `/tmp/sshd`). `/usr/local/{bin,sbin}` is
        NOT treated as trusted here — it's operator-writable, so an attacker
        dropping a fake `sshd` there must not slip past;
      * the process `name` doesn't match the basename of its real `exe`
        (e.g. `name=sshd` but `exe=/usr/bin/nc`). `name` is attacker-settable
        (argv[0] / prctl), so a mismatch against the on-disk binary is itself a
        strong masquerade tell even when the exe sits in a system dir.
    """
    out: list[IOAFinding] = []
    for proc in processes[:_MAX_PROCS]:
        try:
            name = _basename(proc.get('name'))
            exe = proc.get('exe')
            if name not in _SYSTEM_BINARY_NAMES:
                continue
            if not exe:
                # No exe path → can't conclude masquerade (kernel thread, etc.)
                continue
            npath = _resolved_norm_path(exe)
            exe_base = _basename(exe)
            outside_trusted = not _in_masquerade_trusted_dir(npath)
            name_exe_mismatch = bool(exe_base) and exe_base != name
            if outside_trusted or name_exe_mismatch:
                reasons = []
                if outside_trusted:
                    reasons.append('exe_outside_system_dir')
                if name_exe_mismatch:
                    reasons.append('name_exe_basename_mismatch')
                out.append(
                    IOAFinding(
                        rule_id='IOA-006',
                        name='System-binary name running from a non-system path',
                        mitre_technique='T1036.005',
                        mitre_tactic='Defense Evasion',
                        severity='high',
                        evidence={
                            'pid': proc.get('pid'),
                            'name': proc.get('name'),
                            'exe': exe,
                            'exe_basename': exe_base,
                            'reasons': reasons,
                        },
                    )
                )
        except Exception:
            continue
    return out


def _rule_server_spawns_shell(
    processes: list[dict[str, Any]],
    _tree_pairs: int,
    _event_summary: dict[str, Any],
) -> list[IOAFinding]:
    """T1505.003 / T1059 — a server/db daemon is the parent of a shell (webshell).

    `list_processes()` has no ppid, so we reconstruct lineage from the pid/ppid
    fields when present (a collector may enrich them) by building a pid→name
    map. Defensive: silently does nothing if no ppid data is available.
    """
    out: list[IOAFinding] = []
    pid_to_name: dict[Any, str] = {}
    for proc in processes[:_MAX_PROCS]:
        try:
            pid = proc.get('pid')
            if pid is not None:
                pid_to_name[pid] = _norm_name(proc.get('name'))
        except Exception:
            continue
    for proc in processes[:_MAX_PROCS]:
        try:
            ppid = proc.get('ppid')
            if ppid is None:
                continue
            child = _norm_name(proc.get('name'))
            if child not in SHELL_LIKE_NAMES:
                continue
            parent = pid_to_name.get(ppid, '')
            # Strip a possible version suffix so 'postgres: ...' still matches.
            parent_base = parent.split(':', 1)[0].strip()
            if parent_base in _SERVER_PARENT_NAMES:
                out.append(
                    IOAFinding(
                        rule_id='IOA-007',
                        name='Server / database process spawned a shell (possible web shell)',
                        mitre_technique='T1505.003',
                        mitre_tactic='Persistence',
                        severity='critical',
                        evidence={
                            'pid': proc.get('pid'),
                            'ppid': ppid,
                            'parent': parent,
                            'child': proc.get('name'),
                        },
                    )
                )
        except Exception:
            continue
    return out


def _rule_short_lived_burst(
    _processes: list[dict[str, Any]],
    _tree_pairs: int,
    event_summary: dict[str, Any],
) -> list[IOAFinding]:
    """T1059 — a burst of short-lived processes (recon / automation loop).

    Many processes appearing and disappearing between samples is the shape of
    an enumeration script (`whoami; id; uname; ...`) or a fork-loop.
    """
    try:
        count = float(event_summary.get('evt_short_lived_count') or 0.0)
    except (TypeError, ValueError):
        return []
    if count < _SHORT_LIVED_BURST_THRESHOLD:
        return []
    return [
        IOAFinding(
            rule_id='IOA-008',
            name='Short-lived process burst (recon / automation)',
            mitre_technique='T1059',
            mitre_tactic='Execution',
            severity='medium',
            evidence={
                'evt_short_lived_count': count,
                'threshold': _SHORT_LIVED_BURST_THRESHOLD,
            },
        )
    ]


def _rule_outbound_fanout(
    _processes: list[dict[str, Any]],
    _tree_pairs: int,
    event_summary: dict[str, Any],
) -> list[IOAFinding]:
    """T1071 Application Layer Protocol (C2, heuristic) — fan-out to many new
    outbound destinations in one window (beaconing / scanning / spraying)."""
    try:
        count = float(event_summary.get('evt_new_outbound_count') or 0.0)
    except (TypeError, ValueError):
        return []
    if count < _NEW_OUTBOUND_FANOUT_THRESHOLD:
        return []
    return [
        IOAFinding(
            rule_id='IOA-009',
            name='Fan-out to many new outbound destinations (possible C2 / spray)',
            mitre_technique='T1071',
            mitre_tactic='Command and Control',
            severity='medium',
            evidence={
                'evt_new_outbound_count': count,
                'threshold': _NEW_OUTBOUND_FANOUT_THRESHOLD,
            },
        )
    ]


def _rule_interpreter_inline_exec(
    processes: list[dict[str, Any]],
    _tree_pairs: int,
    _event_summary: dict[str, Any],
) -> list[IOAFinding]:
    """T1059.006 — an interpreter passed an inline `exec()`/`eval()` payload.

    `python -c '...exec(...)...'` and friends are a common stager shape.
    """
    pat = re.compile(r'python[0-9.]*\b[^\n]*-c\b[^\n]*(?:exec\(|eval\(|__import__)')
    out: list[IOAFinding] = []
    for proc in processes[:_MAX_PROCS]:
        try:
            cmd = _norm_cmd(proc)
            if not cmd:
                continue
            if pat.search(cmd):
                out.append(
                    IOAFinding(
                        rule_id='IOA-010',
                        name='Interpreter inline exec/eval payload',
                        mitre_technique='T1059.006',
                        mitre_tactic='Execution',
                        severity='medium',
                        evidence={
                            'pid': proc.get('pid'),
                            'cmdline': _snippet(_cmdline_str(proc)),
                        },
                    )
                )
        except Exception:
            continue
    return out


# Rule registry. Order is presentation-only; findings are independent.
_RULES = (
    _rule_office_spawns_shell,
    _rule_encoded_powershell,
    _rule_deobfuscate_pipe_to_shell,
    _rule_lolbin_network_fetch,
    _rule_exec_from_world_writable,
    _rule_masquerade_system_binary,
    _rule_server_spawns_shell,
    _rule_short_lived_burst,
    _rule_outbound_fanout,
    _rule_interpreter_inline_exec,
)


__all__ = ['IOAFinding', 'run_ioa']
