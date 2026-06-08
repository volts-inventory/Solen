import hashlib
import json
import os
import random
import shutil
import time
from urllib.parse import urlparse

import requests

from .paths import state_dir as _state_dir


def _fsync_dir(path):
    """fsync the directory containing `path` so a rename within it is durable."""
    try:
        dir_fd = os.open(os.path.dirname(path) or '.', os.O_RDONLY)
        try:
            os.fsync(dir_fd)
        finally:
            os.close(dir_fd)
    except OSError:
        pass


def _open_part(part, append):
    """Open the resumable `.part` download file with owner-only perms (POSIX).

    A plain `open(part, 'wb')` creates the file under the process umask
    (typically world-readable 0644), exposing in-progress model bytes to
    other local users while the download streams. We pre-create with
    `os.open(..., 0o600)` so only the final swap is needed to expose nothing
    extra. On non-POSIX, fall back to the normal open (mode bits are a no-op
    there anyway).
    """
    if os.name != 'posix':
        return open(part, 'ab' if append else 'wb')
    flags = os.O_CREAT | os.O_WRONLY
    flags |= os.O_APPEND if append else os.O_TRUNC
    fd = os.open(part, flags, 0o600)
    return os.fdopen(fd, 'ab' if append else 'wb')


def _write_atomic(path, data_bytes):
    tmp = path + '.tmp'
    with open(tmp, 'wb') as f:
        f.write(data_bytes)
        # model.json is the most safety-critical file; force the bytes to
        # disk before the rename so a crash mid-write can't leave a
        # truncated tmp that os.replace then promotes.
        f.flush()
        try:
            os.fsync(f.fileno())
        except OSError:
            pass
    os.replace(tmp, path)
    # fsync the containing directory so the rename itself is durable.
    _fsync_dir(path)
    try:
        if os.name == 'posix':
            os.chmod(path, 0o600)
    except Exception:
        pass


def _sha256_bytes(b):
    h = hashlib.sha256()
    h.update(b)
    return h.hexdigest()


# Name of the marker file recording the sha256 of the last model the updater
# (or a rollback) deliberately installed. The tamper watchdog consults this so
# an operator-initiated model swap doesn't masquerade as `tamper_model_changed`.
LAST_UPDATE_HASH_BASENAME = 'model.last_update.sha256'


def last_update_hash_path(state_dir=None):
    base = state_dir if state_dir is not None else _state_dir()
    return os.path.join(base, LAST_UPDATE_HASH_BASENAME)


def _record_last_update_hash(active_path):
    """Record the sha256 of the freshly-installed active model.

    Best-effort: a failure here only means the watchdog may emit one
    benign `tamper_model_changed` after a legitimate update — it never
    blocks the install.
    """
    try:
        with open(active_path, 'rb') as f:
            digest = _sha256_bytes(f.read())
    except OSError:
        return
    marker = last_update_hash_path(os.path.dirname(active_path))
    try:
        with open(marker, 'w') as f:
            f.write(digest)
        if os.name == 'posix':
            try:
                os.chmod(marker, 0o600)
            except OSError:
                pass
    except OSError:
        pass


def _looks_like_model(data_bytes):
    """Best-effort structural validation of a model.json payload.

    Used as the integrity floor when no checksum is configured: a resumed
    or garbage `.part` must at least parse as JSON with the fields the
    runtime model loader requires before we trust it enough to swap in.
    """
    try:
        obj = json.loads(data_bytes)
    except (ValueError, TypeError):
        return False
    if not isinstance(obj, dict):
        return False
    return 'feature_names' in obj and 'weights' in obj


def _backup_prev_active(dest):
    """Snapshot the current active model to `model.prev.json` (a COPY).

    Crucially this *copies* rather than moves, so `model.json` is never
    momentarily absent: the install path does the prev backup BEFORE the
    final `os.replace(.new, model.json)`. A crash between the two leaves the
    old active model fully intact. The copy goes through a tmp file +
    `os.replace` so `prev` itself is never half-written. On POSIX the backup
    is chmod'd to 0600 after the rename, matching the active model.json
    hardening (model weights aren't secret, so this is consistency rather
    than a credential leak — shutil.copyfile would otherwise leave it
    world-readable 0644 under the umask).
    """
    prev = os.path.join(os.path.dirname(dest), 'model.prev.json')
    try:
        if os.path.isfile(dest):
            prev_tmp = prev + '.tmp'
            shutil.copyfile(dest, prev_tmp)
            os.replace(prev_tmp, prev)
            if os.name == 'posix':
                try:
                    os.chmod(prev, 0o600)
                except OSError:
                    pass
            _fsync_dir(prev)
    except Exception:
        pass


def _install_new_model(dest):
    """Atomically promote `dest + '.new'` to `dest`, fsyncing the directory.

    Ordering guarantee (Finding 2): the caller has already snapshotted the
    current active into `model.prev.json` via `_backup_prev_active`, so this
    single `os.replace` swaps the new model in without ever leaving
    `model.json` absent. The directory fsync makes the rename durable.
    """
    os.replace(dest + '.new', dest)
    _fsync_dir(dest)
    # Record the installed hash so the tamper watchdog treats this
    # operator-initiated swap as legitimate rather than tamper (Finding 7).
    _record_last_update_hash(dest)


def rollback_model(on_error=None):
    """Promote the previous good model back to active.

    The displaced (presumed bad) active model is preserved as
    `model.bad.json` for forensics rather than destroyed, and `prev` is
    moved into place atomically. Returns True only after the swap truly
    succeeds; returns False (a no-op) when there is no `prev` to roll back
    to.
    """
    state_dir = _state_dir()
    active = os.path.join(state_dir, 'model.json')
    prev = os.path.join(state_dir, 'model.prev.json')
    bad = os.path.join(state_dir, 'model.bad.json')
    if not os.path.isfile(prev):
        if on_error:
            try:
                on_error('rollback_missing_prev', {'prev': prev})
            except Exception:
                pass
        return False
    try:
        # Set aside the (bad) active model WITHOUT destroying prev. If
        # there is no active file, there is simply nothing to set aside.
        if os.path.isfile(active):
            if os.path.isfile(bad):
                try:
                    os.remove(bad)
                except Exception:
                    pass
            os.replace(active, bad)
        # Promote the previous good model to active.
        os.replace(prev, active)
        # A rollback is operator-initiated too — record the now-active hash
        # so the watchdog doesn't flag it as tamper (Finding 7).
        _record_last_update_hash(active)
        return True
    except Exception as e:
        if on_error:
            try:
                on_error('rollback_error', {'error': str(e)})
            except Exception:
                pass
        return False


def maybe_update_model(cfg=None, on_error=None):
    src = None
    expected_sha = None
    if cfg:
        src = cfg.get('model_url')
        expected_sha = cfg.get('model_sha256')
    if not src:
        src = os.environ.get('SOLEN_MODEL_URL')
    if not expected_sha:
        expected_sha = os.environ.get('SOLEN_MODEL_SHA256')
    if not src:
        return False
    parsed = urlparse(src)
    dest = os.path.join(_state_dir(), 'model.json')
    part = dest + '.part'

    if parsed.scheme == 'http':
        # Refuse plaintext HTTP for a network model fetch: an on-path attacker
        # could swap the model to blind detection. Require https (or a local
        # file:// source). Fail closed.
        if on_error:
            try:
                on_error('update_insecure_scheme', {'url': src, 'scheme': 'http'})
            except Exception:
                pass
        return False

    if parsed.scheme == 'https':
        if not expected_sha:
            # No verified checksum for a network source means we'd install
            # whatever bytes arrive (structural validation is NOT integrity).
            # Treat "no checksum" as fail-closed for network fetches; a
            # local file:// source may still rely on structural validation.
            if on_error:
                try:
                    on_error('update_missing_checksum', {'url': src})
                except Exception:
                    pass
            return False
        max_attempts = 5
        for attempt in range(max_attempts):
            try:
                # Resume if a partial exists
                start = 0
                headers = {}
                if os.path.isfile(part):
                    try:
                        start = os.path.getsize(part)
                    except Exception:
                        start = 0
                if start > 0:
                    headers['Range'] = 'bytes=%d-' % start

                with requests.get(src, timeout=15, headers=headers, stream=True) as r:
                    if r.status_code == 416:
                        # Range not satisfiable; start over
                        try:
                            os.remove(part)
                        except Exception:
                            pass
                        raise ValueError('range_not_satisfiable')
                    if r.status_code not in (200, 206):
                        r.raise_for_status()

                    mode = 'ab' if (r.status_code == 206 and start > 0) else 'wb'
                    if mode == 'wb' and os.path.isfile(part):
                        try:
                            os.remove(part)
                        except Exception:
                            pass

                    with _open_part(part, append=(mode == 'ab')) as f:
                        for chunk in r.iter_content(chunk_size=1024 * 64):
                            if not chunk:
                                continue
                            f.write(chunk)

                # Integrity gate: a resumed/garbage .part must NEVER reach
                # model.json unverified. Prefer the configured checksum;
                # when absent fall back to structural validation so a
                # corrupt partial can't be installed silently.
                with open(part, 'rb') as f:
                    data = f.read()
                if expected_sha:
                    actual = _sha256_bytes(data)
                    if actual.lower() != expected_sha.lower():
                        # On mismatch, discard the partial and retry.
                        try:
                            os.remove(part)
                        except Exception:
                            pass
                        raise ValueError('checksum_mismatch')
                elif not _looks_like_model(data):
                    try:
                        os.remove(part)
                    except Exception:
                        pass
                    raise ValueError('invalid_model_payload')

                # Durably write + verify the new model FIRST, then snapshot
                # the current active as the backup (a COPY, so model.json
                # stays present), then atomically swap the new model in.
                # Ordering guarantees model.json is never absent and a crash
                # at any point leaves a valid active model.
                _write_atomic(dest + '.new', data)
                _backup_prev_active(dest)
                _install_new_model(dest)

                # Cleanup partial file after successful swap
                try:
                    os.remove(part)
                except Exception:
                    pass

                return True
            except Exception as e:
                if on_error:
                    try:
                        on_error('update_http_error', {'url': src, 'attempt': attempt + 1, 'error': str(e)})
                    except Exception:
                        pass
                # backoff with jitter
                base = 0.5 * (2 ** attempt)
                sleep_s = min(10.0, base + random.uniform(0, 0.5))
                time.sleep(sleep_s)
        return False

    if parsed.scheme == 'file' or parsed.scheme == '':
        local_path = parsed.path if parsed.scheme == 'file' else src
        if os.path.isfile(local_path):
            try:
                with open(local_path, 'rb') as f:
                    data = f.read()
                if expected_sha:
                    actual = _sha256_bytes(data)
                    if actual.lower() != expected_sha.lower():
                        raise ValueError('checksum_mismatch')
                elif not _looks_like_model(data):
                    raise ValueError('invalid_model_payload')
                # Write + verify the new model durably first, snapshot the
                # current active (copy), then atomically swap. model.json is
                # never absent across the operation.
                _write_atomic(dest + '.new', data)
                _backup_prev_active(dest)
                _install_new_model(dest)
                return True
            except Exception as e:
                if on_error:
                    try:
                        on_error('update_file_error', {'path': local_path, 'error': str(e)})
                    except Exception:
                        pass
                return False
        return False

    return False


def ensure_pinned_model(cfg=None, on_error=None):
    pinned_sha = None
    if cfg:
        pinned_sha = cfg.get('pinned_model_sha256')
    if not pinned_sha:
        pinned_sha = os.environ.get('SOLEN_MODEL_PIN_SHA256')
    if not pinned_sha:
        return True

    dest = os.path.join(_state_dir(), 'model.json')
    prev = os.path.join(_state_dir(), 'model.prev.json')

    # If active matches pinned, nothing to do
    try:
        if os.path.isfile(dest):
            with open(dest, 'rb') as f:
                if _sha256_bytes(f.read()).lower() == pinned_sha.lower():
                    return True
    except Exception:
        pass

    # Try previous model
    try:
        if os.path.isfile(prev):
            with open(prev, 'rb') as f:
                if _sha256_bytes(f.read()).lower() == pinned_sha.lower():
                    try:
                        os.replace(prev, dest)
                        _record_last_update_hash(dest)
                        return True
                    except Exception as e:
                        if on_error:
                            try:
                                on_error('pin_swap_error', {'error': str(e)})
                            except Exception:
                                pass
                        return False
    except Exception:
        pass

    # If neither active nor prev match, refuse to proceed
    if on_error:
        try:
            on_error('pin_missing_version', {})
        except Exception:
            pass
    return False


