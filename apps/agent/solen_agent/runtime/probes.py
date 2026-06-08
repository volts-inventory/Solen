"""Live-inspection probe executor.

The agent polls `GET /v1/agents/{id}/probes/pending` once per tick. For
each probe handed back, we look up the handler by `kind`, run it with
the supplied `params`, and POST the result (or error) to
`POST /v1/agents/{id}/probes/{probe_id}/result`.

Two classes of probe:

* **Read-only** (`probe.*`) — list processes, list connections, list
  listening ports, agent self-check, system summary. No side effects.
* **Mutating** (`action.*`) — kill a PID, quarantine a file. The
  server requires `confirm=true` at enqueue time; the handlers here
  enforce a second layer of safety: refuse to kill PID 0/1 or our own
  PID (and verify the process identity to defeat PID reuse), and refuse
  to quarantine paths that resolve under a system denylist (`/etc`,
  `/boot`, `/usr`, `/bin`, …) or the quarantine dir itself. Quarantined
  files are moved by their hashed name into the agent's quarantine dir.

Every handler returns a JSON-serialisable dict on success, or raises a
`ProbeError` to land the row in `failed` with a human-readable string.
The HTTP layer never sees raw exceptions — failures go through
`error=` so the operator's SPA renders them inline instead of staring
at a generic 500.
"""

from __future__ import annotations

import datetime as dt
import errno
import hashlib
import os
import platform
import shutil
import signal
import stat
import time
from typing import Any, Callable, Iterable

import psutil
import requests

from . import enroll as enroll_module
from . import log
from .paths import solen_home

POLL_TIMEOUT_SECS = 5
MAX_PROBES_PER_TICK = 5
PROCESS_LIST_LIMIT = 500
CONNECTION_LIST_LIMIT = 500
QUARANTINE_DIRNAME = 'quarantine'

# Whether this platform supports the fd-relative primitives the quarantine
# action's TOCTOU-safe path requires. Captured at import time against the REAL
# os module so a test (or anything) monkeypatching `os.stat`/`os.open` can't
# silently flip us into the legacy fallback. Both the directory-pinning flags
# and `dir_fd=` on stat/open/unlink/rename must be present.
_QUARANTINE_HAS_DIR_FD = (
    hasattr(os, 'O_DIRECTORY')
    and hasattr(os, 'O_NOFOLLOW')
    # Every os call we issue with `dir_fd=` must actually support it, not just
    # stat/open — otherwise a platform exposing dir_fd on some but not all of
    # these would raise mid-mutation. All five are present together on Linux/macOS.
    and {os.stat, os.open, os.unlink, os.rename, os.chmod}.issubset(
        getattr(os, 'supports_dir_fd', set())
    )
)

# System directories whose contents must never be quarantined (moved/deleted)
# by a remote action — doing so could brick the host. Paths are compared after
# `os.path.realpath` resolves symlinks, so a symlinked path can't smuggle a
# protected target past the check. The agent is the LAST line of defence for a
# direct operator-issued probe, so this list mirrors the backend's
# `_QUARANTINE_PATH_DENYLIST` (apps/backend/app/services/response.py) exactly so
# the two layers agree. Bare root `/` is denied as an exact match only (handled
# in `_quarantine_containment_error`); every other entry denies the dir itself
# and any child. Trailing slash on the POSIX prefixes makes the prefix test
# refuse `/etc/...` while still allowing an unrelated `/etcfoo`.
_QUARANTINE_DENYLIST: tuple[str, ...] = (
    '/bin/', '/sbin/', '/usr/', '/lib/', '/lib64/', '/etc/', '/boot/',
    '/dev/', '/proc/', '/sys/', '/var/', '/root/', '/home/',
    'c:\\windows\\', 'c:\\program files\\',
)


class ProbeError(Exception):
    """Raised by handlers to land a result row in `failed` with a message."""


# ---------------------------------------------------------------------------
# Read-only probes
# ---------------------------------------------------------------------------


def _process_row(p: psutil.Process) -> dict[str, Any]:
    """Snapshot one process. Each `as_dict` field can raise on its own; we
    collect what we can and substitute `None` for the rest."""
    fields = ['pid', 'ppid', 'name', 'username', 'exe', 'cmdline', 'create_time']
    try:
        info = p.as_dict(attrs=fields, ad_value=None)
    except (psutil.NoSuchProcess, psutil.AccessDenied):
        return {'pid': p.pid, 'name': None, 'unavailable': True}
    cpu = None
    mem_mb = None
    try:
        cpu = p.cpu_percent(interval=None)
    except (psutil.NoSuchProcess, psutil.AccessDenied):
        pass
    try:
        mem = p.memory_info()
        mem_mb = round(mem.rss / (1024 * 1024), 2)
    except (psutil.NoSuchProcess, psutil.AccessDenied):
        pass
    cmd = info.get('cmdline')
    if isinstance(cmd, list):
        cmd_str = ' '.join(cmd)
    else:
        cmd_str = cmd
    return {
        'pid': info.get('pid'),
        'ppid': info.get('ppid'),
        'name': info.get('name'),
        'username': info.get('username'),
        'exe': info.get('exe'),
        'cmdline': cmd_str,
        'create_time': info.get('create_time'),
        'cpu_percent': cpu,
        'rss_mb': mem_mb,
    }


def probe_processes(_params: dict[str, Any]) -> dict[str, Any]:
    rows: list[dict[str, Any]] = []
    iterator: Iterable[psutil.Process] = psutil.process_iter()
    for p in iterator:
        try:
            rows.append(_process_row(p))
        except Exception as e:
            rows.append({'pid': getattr(p, 'pid', None), 'error': str(e)})
        if len(rows) >= PROCESS_LIST_LIMIT:
            break
    rows.sort(key=lambda r: (-(r.get('rss_mb') or 0), r.get('pid') or 0))
    return {'count': len(rows), 'limit': PROCESS_LIST_LIMIT, 'processes': rows}


def _conn_row(c: Any) -> dict[str, Any]:
    laddr = getattr(c, 'laddr', None) or None
    raddr = getattr(c, 'raddr', None) or None
    return {
        'fd': getattr(c, 'fd', None),
        'family': str(getattr(c, 'family', '')),
        'type': str(getattr(c, 'type', '')),
        'laddr': f'{laddr.ip}:{laddr.port}' if laddr else None,
        'raddr': f'{raddr.ip}:{raddr.port}' if raddr else None,
        'status': getattr(c, 'status', None),
        'pid': getattr(c, 'pid', None),
    }


def probe_connections(_params: dict[str, Any]) -> dict[str, Any]:
    try:
        conns = psutil.net_connections(kind='inet')
    except (psutil.AccessDenied, OSError) as e:
        raise ProbeError(f'net_connections denied: {e}') from e
    rows = [_conn_row(c) for c in conns][:CONNECTION_LIST_LIMIT]
    return {'count': len(rows), 'limit': CONNECTION_LIST_LIMIT, 'connections': rows}


def probe_listening_ports(_params: dict[str, Any]) -> dict[str, Any]:
    try:
        conns = psutil.net_connections(kind='inet')
    except (psutil.AccessDenied, OSError) as e:
        raise ProbeError(f'net_connections denied: {e}') from e
    rows: list[dict[str, Any]] = []
    seen: set[tuple[str, int]] = set()
    for c in conns:
        if c.status != psutil.CONN_LISTEN:
            continue
        if not c.laddr:
            continue
        key = (c.laddr.ip, c.laddr.port)
        if key in seen:
            continue
        seen.add(key)
        rows.append(_conn_row(c))
    rows.sort(key=lambda r: (r.get('laddr') or ''))
    return {'count': len(rows), 'listening': rows}


def probe_self_check(_params: dict[str, Any]) -> dict[str, Any]:
    """Mirror the `solen --health` probe so the operator doesn't need shell."""
    from .loop import run_health_check  # local import to avoid cycles

    detail = run_health_check(detailed=True)
    return detail if isinstance(detail, dict) else {'ok': bool(detail)}


def probe_system(_params: dict[str, Any]) -> dict[str, Any]:
    boot = psutil.boot_time()
    return {
        'hostname': platform.node(),
        'platform': platform.platform(),
        'system': platform.system(),
        'release': platform.release(),
        'python_version': platform.python_version(),
        'boot_time': boot,
        'uptime_secs': int(max(0.0, time.time() - boot)),
        'cpu_percent': psutil.cpu_percent(interval=None),
        'mem_percent': psutil.virtual_memory().percent,
        'disk_percent': psutil.disk_usage('/').percent,
        'load_avg': list(psutil.getloadavg()) if hasattr(psutil, 'getloadavg') else None,
    }


# ---------------------------------------------------------------------------
# Mutating actions
# ---------------------------------------------------------------------------


def _quarantine_dir() -> str:
    d = os.path.join(solen_home(), QUARANTINE_DIRNAME)
    os.makedirs(d, exist_ok=True)
    if os.name == 'posix':
        try:
            os.chmod(d, 0o700)
        except OSError:
            pass
    return d


def _sha256_of_fd(fd: int) -> str:
    """sha256 the inode behind an already-open fd (no re-open → no TOCTOU)."""
    h = hashlib.sha256()
    while True:
        chunk = os.read(fd, 64 * 1024)
        if not chunk:
            break
        h.update(chunk)
    return h.hexdigest()


def _install_dir() -> str:
    """Best-effort path to the agent's installed package dir (denied target)."""
    try:
        return os.path.realpath(os.path.join(os.path.dirname(__file__), '..', '..'))
    except Exception:
        return ''


def _quarantine_containment_error(real_path: str) -> str | None:
    """Return an error string if `real_path` (already realpath-resolved) is a
    forbidden quarantine target, else None.

    Refuses system directories on the denylist, the agent install dir, and the
    quarantine dir itself, so a remote action can never move/delete (e.g.)
    /etc/shadow or a file out of the quarantine store.
    """
    # Bare root: deny an exact match only (never as a prefix, or every absolute
    # path would be refused). Mirror the backend's `_path_is_denied` normalise:
    # strip a trailing path separator, lowercase for the case-insensitive
    # Windows entries.
    norm = real_path.strip().lower().rstrip('/').rstrip('\\') or '/'
    if norm == '/':
        return f'refusing to quarantine protected path: {real_path}'
    for deny in _QUARANTINE_DENYLIST:
        deny = deny.lower()
        if '\\' in deny:
            d = deny.rstrip('\\')
            if norm == d or norm.startswith(d + '\\'):
                return f'refusing to quarantine protected path: {real_path}'
        else:
            d = deny.rstrip('/')
            if norm == d or norm.startswith(d + '/'):
                return f'refusing to quarantine protected path: {real_path}'
    # The install-dir / quarantine-dir checks compare against realpath outputs,
    # which are case-sensitive on POSIX — keep the original (non-lowercased)
    # path here, only normalising the separator.
    low = real_path.replace('\\', '/')
    install = _install_dir()
    if install and (low == install or low.startswith(install + '/')):
        return f'refusing to quarantine the agent install dir: {real_path}'
    try:
        qdir = os.path.realpath(os.path.join(solen_home(), QUARANTINE_DIRNAME))
    except Exception:
        qdir = ''
    if qdir and (low == qdir or low.startswith(qdir + '/')):
        return 'refusing to quarantine a file already inside the quarantine dir'
    return None


def action_kill_pid(params: dict[str, Any]) -> dict[str, Any]:
    """Kill a process by PID. SIGTERM first, SIGKILL after the grace.

    Refuses PID 0 (reserved), PID 1 (init), and the agent's own PID
    so an operator can't accidentally take down init or the agent
    process itself.
    """
    raw_pid = params.get('pid')
    try:
        pid = int(raw_pid)
    except (TypeError, ValueError):
        raise ProbeError('pid must be an integer') from None
    if pid <= 1:
        raise ProbeError(f'refusing to signal pid={pid}')
    if pid == os.getpid():
        raise ProbeError('refusing to signal own pid')

    sig_name = str(params.get('signal') or 'SIGTERM').upper()
    sig = getattr(signal, sig_name, None)
    if sig is None:
        raise ProbeError(f'unknown signal: {sig_name}')

    try:
        proc = psutil.Process(pid)
    except psutil.NoSuchProcess as e:
        raise ProbeError(f'pid {pid} not found') from e
    name = None
    try:
        name = proc.name()
    except (psutil.NoSuchProcess, psutil.AccessDenied):
        pass

    # Defeat PID reuse: capture the process's start time now and re-verify it
    # immediately before signalling. If the kernel has recycled the PID onto a
    # different process between our poll and the signal, create_time changes and
    # we refuse rather than kill the unrelated process. When the operator passed
    # `expected_create_time`, require it to match too.
    create_time = None
    try:
        create_time = proc.create_time()
    except (psutil.NoSuchProcess, psutil.AccessDenied):
        pass
    expected_ct = params.get('expected_create_time')
    if expected_ct is not None and create_time is not None:
        try:
            if abs(float(expected_ct) - float(create_time)) > 1e-3:
                raise ProbeError(
                    f'pid {pid} identity changed (create_time mismatch) — '
                    'refusing to signal a possibly-reused pid'
                )
        except (TypeError, ValueError):
            raise ProbeError('expected_create_time must be numeric') from None

    # Dry-run: snapshot what we'd kill without actually signalling. Lets
    # an operator confirm they're looking at the right process before
    # committing to a SIGTERM. Runs AFTER the PID-reuse / create_time identity
    # validation above so the preview reflects the same safety checks the real
    # kill would enforce. Returns the same shape with `dry_run=True`.
    if params.get('dry_run'):
        username = None
        try:
            username = proc.username()
        except (psutil.NoSuchProcess, psutil.AccessDenied):
            pass
        # Deliberately do NOT echo back the process `cmdline`. A dry-run is a
        # one-shot confirmation of "would terminate this process", but the
        # cmdline can carry secrets (tokens/passwords passed as args) and
        # returning it would turn the destructive action into a repeatable
        # recon primitive. The real (non-dry-run) kill result returns neither
        # cmdline nor username, so omitting cmdline here also keeps parity.
        return {
            'pid': pid,
            'name': name,
            'signal': sig_name,
            'create_time': create_time,
            'dry_run': True,
            'still_alive': True,
            'cmdline': None,  # redacted — see note above
            'username': username,
        }

    try:
        # Re-check identity right before the signal: a NoSuchProcess (or a
        # changed create_time) here means the original process is gone.
        if create_time is not None and proc.create_time() != create_time:
            raise ProbeError(
                f'pid {pid} was recycled before signal — refusing to kill '
                'the replacement process'
            )
        proc.send_signal(sig)
    except psutil.AccessDenied as e:
        raise ProbeError(f'permission denied signalling pid {pid}') from e
    except psutil.NoSuchProcess as e:
        raise ProbeError(f'pid {pid} disappeared before signal') from e

    # Best-effort wait for graceful exit on SIGTERM, then SIGKILL.
    grace_ms = int(params.get('grace_ms') or 2000)
    if sig == signal.SIGTERM and grace_ms > 0:
        try:
            proc.wait(timeout=grace_ms / 1000.0)
        except psutil.TimeoutExpired:
            try:
                proc.send_signal(signal.SIGKILL)
            except (psutil.AccessDenied, psutil.NoSuchProcess):
                pass

    alive = True
    try:
        alive = proc.is_running() and proc.status() != psutil.STATUS_ZOMBIE
    except (psutil.NoSuchProcess, psutil.AccessDenied):
        alive = False

    return {
        'pid': pid,
        'name': name,
        'signal': sig_name,
        'create_time': create_time,
        'still_alive': alive,
    }


def _stat_matches(name: str, dir_fd: int, dev: int, ino: int) -> None:
    """`stat` `name` relative to `dir_fd` and raise unless it still names the
    verified (dev, ino) and is not a symlink.

    Operating relative to the pinned `dir_fd` means the parent directory is
    never re-resolved from the path string, so the only thing an attacker can
    swap is the leaf inside the already-opened directory — which this dev/ino
    recheck catches.
    """
    try:
        cur = os.stat(name, dir_fd=dir_fd, follow_symlinks=False)
    except OSError as e:
        raise ProbeError(f'path changed before move (stat failed: {e})') from e
    if stat.S_ISLNK(cur.st_mode):
        raise ProbeError('path became a symlink before move — refusing')
    if cur.st_ino != ino or cur.st_dev != dev:
        raise ProbeError(
            'path changed before move (inode mismatch) — refusing to '
            'move/delete an unrelated file'
        )


def _quarantine_legacy(
    real_path: str, params: dict[str, Any]
) -> dict[str, Any]:
    """Fallback for platforms lacking O_DIRECTORY/O_NOFOLLOW/dir_fd support.

    NOTE: this path cannot pin the parent directory by fd, so it carries the
    residual intermediate-directory TOCTOU the dir_fd path eliminates. The
    agent's quarantine action is documented for Linux/macOS, where the dir_fd
    path is always taken; this branch exists only so the handler degrades
    gracefully on an exotic platform rather than crashing.
    """
    open_flags = os.O_RDONLY
    if hasattr(os, 'O_NOFOLLOW'):
        open_flags |= os.O_NOFOLLOW
    try:
        fd = os.open(real_path, open_flags)
    except OSError as e:
        raise ProbeError(f'open failed: {e}') from e
    try:
        try:
            st = os.fstat(fd)
        except OSError as e:
            raise ProbeError(f'fstat failed: {e}') from e
        if not stat.S_ISREG(st.st_mode):
            raise ProbeError('refusing to quarantine a non-regular file')
        actual = _sha256_of_fd(fd)
    finally:
        os.close(fd)

    expected = params.get('expected_sha256')
    if expected is not None:
        if not isinstance(expected, str) or expected.lower() != actual.lower():
            raise ProbeError(
                f'sha256 mismatch (expected={expected!s}, actual={actual})'
            )

    # Dry-run: confirm the target, hash, and intended destination without
    # moving the file. Useful for verifying the right inode is in scope
    # before a quarantine action gets recorded as a destructive event. Runs
    # after the sha256 verification above so the preview reflects the same
    # safety checks the real move would enforce.
    if params.get('dry_run'):
        size = None
        try:
            size = os.path.getsize(real_path)
        except OSError:
            pass
        return {
            'path': real_path,
            'sha256': actual,
            'dry_run': True,
            'quarantine_path': os.path.join(_quarantine_dir(), actual),
            'size_bytes': size,
        }

    dest = os.path.join(_quarantine_dir(), actual)
    if os.path.exists(dest):
        try:
            os.remove(real_path)
        except OSError as e:
            raise ProbeError(f'remove failed: {e}') from e
        return {
            'path': real_path,
            'sha256': actual,
            'quarantine_path': dest,
            'already_quarantined': True,
        }
    try:
        shutil.move(real_path, dest)
    except (OSError, shutil.Error) as e:
        raise ProbeError(f'move failed: {e}') from e
    if os.name == 'posix':
        try:
            os.chmod(dest, 0o400)
        except OSError:
            pass
    return {
        'path': real_path,
        'sha256': actual,
        'quarantine_path': dest,
        'already_quarantined': False,
    }


def action_quarantine_file(params: dict[str, Any]) -> dict[str, Any]:
    """Move a suspect file into the agent's quarantine directory.

    Containment: the path is `realpath`-resolved (defeating symlink tricks)
    and refused if it falls under the system denylist, the agent install dir,
    or the quarantine dir itself — a remote action must never move/delete
    (e.g.) /etc/shadow or a critical system binary. All containment checks run
    BEFORE any fd is opened.

    TOCTOU: the parent directory of the resolved target is opened once with
    `O_DIRECTORY | O_NOFOLLOW` and pinned by fd (`dirfd`). The target file is
    then opened RELATIVE to that fd (`dir_fd=dirfd`) with `O_NOFOLLOW`, fstat'd
    (must be a regular file), and hashed via that same fd — the hash we verify
    is exactly the inode we will mutate. The final stat re-check and the
    move/delete are ALL performed `dir_fd`-relative, so no intermediate path
    component is ever re-resolved from the path string. This eliminates the
    intermediate-directory symlink-swap redirection that a bare path-string
    `shutil.move`/`os.remove` is vulnerable to (arbitrary file move/delete when
    the agent runs as root).

    Residual: the only swap still possible is of the LEAF inside the pinned
    directory between the final `os.stat` recheck and the `rename`/`unlink`.
    That is caught by comparing (st_dev, st_ino) of the recheck against the
    hashed fd immediately before the mutation; it narrows that sliver to a
    dev/ino-verified no-op rather than a path re-resolution.

    On a platform lacking `O_DIRECTORY`/`O_NOFOLLOW`/`dir_fd` we fall back to
    the legacy path-string behavior (see `_quarantine_legacy`); the agent's
    quarantine is documented Linux/macOS, where the dir_fd path is always used.

    Verifies SHA-256 first when the operator supplied `expected_sha256`. The
    quarantined copy is named by its hash and chmod'd 0o400 so even the agent
    user can't accidentally re-execute it.
    """
    path = params.get('path')
    if not isinstance(path, str) or not path:
        raise ProbeError('path required')
    # Resolve symlinks BEFORE the containment check so a symlink can't smuggle
    # a protected target past the denylist.
    real_path = os.path.realpath(os.path.abspath(path))
    contain_err = _quarantine_containment_error(real_path)
    if contain_err is not None:
        raise ProbeError(contain_err)
    if not os.path.isfile(real_path):
        raise ProbeError(f'no such file: {real_path}')

    # Platforms without the fd-relative primitives fall back to the legacy
    # path-string behavior (with its documented residual TOCTOU).
    if not _QUARANTINE_HAS_DIR_FD:
        return _quarantine_legacy(real_path, params)

    parent = os.path.dirname(real_path)
    name = os.path.basename(real_path)

    dirfd = -1
    file_fd = -1
    qdirfd = -1
    try:
        # Pin the parent directory by fd — no symlink, must be a directory.
        try:
            dirfd = os.open(
                parent, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW
            )
        except OSError as e:
            raise ProbeError(f'open parent failed: {e}') from e

        # Open the leaf RELATIVE to the pinned dir, refusing a final symlink.
        try:
            file_fd = os.open(
                name, os.O_RDONLY | os.O_NOFOLLOW, dir_fd=dirfd
            )
        except OSError as e:
            raise ProbeError(f'open failed: {e}') from e

        try:
            st = os.fstat(file_fd)
        except OSError as e:
            raise ProbeError(f'fstat failed: {e}') from e
        if not stat.S_ISREG(st.st_mode):
            raise ProbeError('refusing to quarantine a non-regular file')
        verified_dev = st.st_dev
        verified_ino = st.st_ino
        actual = _sha256_of_fd(file_fd)

        expected = params.get('expected_sha256')
        if expected is not None:
            if not isinstance(expected, str) or expected.lower() != actual.lower():
                raise ProbeError(
                    f'sha256 mismatch (expected={expected!s}, actual={actual})'
                )

        # Dry-run: confirm the target, hash, and intended destination without
        # moving the file. Runs AFTER containment + fd-relative open/fstat +
        # sha256 verification, so the preview reflects exactly the inode the
        # real quarantine would mutate, but BEFORE any rename/unlink.
        if params.get('dry_run'):
            return {
                'path': real_path,
                'sha256': actual,
                'dry_run': True,
                'quarantine_path': os.path.join(_quarantine_dir(), actual),
                'size_bytes': st.st_size,
            }

        dest_dir = _quarantine_dir()
        dest = os.path.join(dest_dir, actual)

        if os.path.exists(dest):
            # Already quarantined these exact bytes — just unlink the live copy,
            # dir_fd-relative, after re-verifying the leaf inode.
            _stat_matches(name, dirfd, verified_dev, verified_ino)
            try:
                os.unlink(name, dir_fd=dirfd)
            except OSError as e:
                raise ProbeError(f'remove failed: {e}') from e
            return {
                'path': real_path,
                'sha256': actual,
                'quarantine_path': dest,
                'already_quarantined': True,
            }

        # Pin the quarantine dir by fd too, so the rename's destination side is
        # likewise not re-resolved from a path string.
        try:
            qdirfd = os.open(
                dest_dir, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW
            )
        except OSError as e:
            raise ProbeError(f'open quarantine dir failed: {e}') from e

        # The dest name is the sha256 hex — no separators, safe as a leaf name.
        dest_name = actual

        # Final leaf re-verify, then rename both ends fd-relative.
        _stat_matches(name, dirfd, verified_dev, verified_ino)
        try:
            os.rename(name, dest_name, src_dir_fd=dirfd, dst_dir_fd=qdirfd)
        except OSError as e:
            if e.errno == errno.EXDEV:
                _quarantine_copy_across_fs(
                    dirfd, qdirfd, name, dest_name, verified_dev, verified_ino
                )
            else:
                raise ProbeError(f'move failed: {e}') from e

        if os.name == 'posix':
            try:
                os.chmod(dest_name, 0o400, dir_fd=qdirfd)
            except OSError:
                pass

        return {
            'path': real_path,
            'sha256': actual,
            'quarantine_path': dest,
            'already_quarantined': False,
        }
    finally:
        for f in (file_fd, qdirfd, dirfd):
            if f >= 0:
                try:
                    os.close(f)
                except OSError:
                    pass


def _quarantine_copy_across_fs(
    src_dirfd: int,
    dst_dirfd: int,
    src_name: str,
    dst_name: str,
    dev: int,
    ino: int,
) -> None:
    """Cross-filesystem fallback for the move when `os.rename` raises EXDEV.

    Re-opens the source RELATIVE to the pinned `src_dirfd` (no symlink),
    re-verifies it is the hashed (dev, ino), copies its bytes into a freshly
    O_CREAT|O_EXCL destination under the pinned quarantine `dst_dirfd`
    (mode 0o400), fsyncs, then unlinks the source dir_fd-relative. Source and
    destination stay pinned by fd throughout, so no path component is
    re-resolved.
    """
    src_fd = -1
    dst_fd = -1
    try:
        try:
            src_fd = os.open(
                src_name, os.O_RDONLY | os.O_NOFOLLOW, dir_fd=src_dirfd
            )
        except OSError as e:
            raise ProbeError(f'cross-device move failed (reopen): {e}') from e
        try:
            st = os.fstat(src_fd)
        except OSError as e:
            raise ProbeError(f'cross-device move failed (fstat): {e}') from e
        if not stat.S_ISREG(st.st_mode):
            raise ProbeError('path became a non-regular file before move')
        if st.st_dev != dev or st.st_ino != ino:
            raise ProbeError(
                'path changed before move (inode mismatch) — refusing to '
                'move/delete an unrelated file'
            )
        try:
            dst_fd = os.open(
                dst_name,
                os.O_CREAT | os.O_EXCL | os.O_WRONLY,
                0o400,
                dir_fd=dst_dirfd,
            )
        except OSError as e:
            raise ProbeError(f'cross-device move failed (create): {e}') from e
        while True:
            chunk = os.read(src_fd, 64 * 1024)
            if not chunk:
                break
            os.write(dst_fd, chunk)
        try:
            os.fsync(dst_fd)
        except OSError:
            pass
        try:
            os.unlink(src_name, dir_fd=src_dirfd)
        except OSError as e:
            raise ProbeError(f'cross-device move failed (unlink): {e}') from e
    finally:
        for f in (src_fd, dst_fd):
            if f >= 0:
                try:
                    os.close(f)
                except OSError:
                    pass


# ---------------------------------------------------------------------------
# Dispatcher
# ---------------------------------------------------------------------------


HANDLERS: dict[str, Callable[[dict[str, Any]], dict[str, Any]]] = {
    'probe.processes': probe_processes,
    'probe.connections': probe_connections,
    'probe.listening_ports': probe_listening_ports,
    'probe.self_check': probe_self_check,
    'probe.system': probe_system,
    'action.kill_pid': action_kill_pid,
    'action.quarantine_file': action_quarantine_file,
}


def _backend_url() -> str | None:
    return os.environ.get('SOLEN_BACKEND_URL')


def _post_result(
    backend: str,
    ident: dict[str, str],
    probe_id: str,
    *,
    result: dict[str, Any] | None,
    error: str | None,
) -> bool:
    url = (
        backend.rstrip('/')
        + f'/v1/agents/{ident["agent_id"]}/probes/{probe_id}/result'
    )
    headers = {'X-API-Key': ident['api_key']}
    payload: dict[str, Any] = {'result': result, 'error': error}
    try:
        r = requests.post(url, json=payload, headers=headers, timeout=POLL_TIMEOUT_SECS)
    except requests.RequestException as e:
        log.log_error('probe_result_post_error', {'error': str(e), 'probe_id': probe_id})
        return False
    if r.status_code // 100 != 2:
        log.log_error(
            'probe_result_post_failed',
            {'status': r.status_code, 'probe_id': probe_id, 'body': r.text[:300]},
        )
        return False
    return True


def execute_one(kind: str, params: dict[str, Any]) -> tuple[dict[str, Any] | None, str | None]:
    """Run a single probe. Returns (result, error) — exactly one is set.

    Pure function: no I/O to the backend, no logging side effects beyond
    psutil/syscalls the handler itself makes. Used directly by tests.
    """
    handler = HANDLERS.get(kind)
    if handler is None:
        return None, f'unknown probe kind: {kind}'
    try:
        out = handler(params or {})
        return out, None
    except ProbeError as e:
        return None, str(e)
    except Exception as e:  # last-resort guard
        return None, f'{type(e).__name__}: {e}'


def drain_pending(*, backend_url: str | None = None) -> int:
    """Pull pending probes from the backend and execute each one.

    Returns the number of probes executed. Best-effort: any single probe's
    failure is reported via the result endpoint, and a backend-side
    network failure logs and returns the count of probes done so far.
    """
    backend = backend_url or _backend_url()
    if not backend:
        return 0
    ident = enroll_module.load_identity()
    if not ident:
        return 0
    pending_url = (
        backend.rstrip('/')
        + f'/v1/agents/{ident["agent_id"]}/probes/pending'
    )
    headers = {'X-API-Key': ident['api_key']}
    try:
        resp = requests.get(
            pending_url,
            headers=headers,
            params={'limit': MAX_PROBES_PER_TICK},
            timeout=POLL_TIMEOUT_SECS,
        )
    except requests.RequestException as e:
        log.log_error('probe_pending_fetch_error', {'error': str(e)})
        return 0
    if resp.status_code // 100 != 2:
        log.log_error(
            'probe_pending_fetch_failed',
            {'status': resp.status_code, 'body': resp.text[:300]},
        )
        return 0

    try:
        body = resp.json()
    except ValueError as e:
        log.log_error('probe_pending_decode_error', {'error': str(e)})
        return 0
    items = body.get('items') if isinstance(body, dict) else None
    if not isinstance(items, list):
        return 0

    done = 0
    for item in items:
        if not isinstance(item, dict):
            continue
        probe_id = item.get('id')
        kind = item.get('kind')
        if not isinstance(probe_id, str) or not isinstance(kind, str):
            continue
        params = item.get('params') if isinstance(item.get('params'), dict) else {}
        log.log_event({'event': 'probe_dispatched', 'probe_id': probe_id, 'kind': kind})
        started = dt.datetime.now(dt.UTC).replace(tzinfo=None)
        result, error = execute_one(kind, params)
        log.log_event({
            'event': 'probe_completed',
            'probe_id': probe_id,
            'kind': kind,
            'ok': error is None,
            'duration_ms': int(
                (dt.datetime.now(dt.UTC).replace(tzinfo=None) - started).total_seconds() * 1000
            ),
        })
        _post_result(backend, ident, probe_id, result=result, error=error)
        done += 1
    return done
