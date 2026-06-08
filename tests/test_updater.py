"""Tests for the model updater (rollback, integrity-gated install, pinning).

The updater module previously had ZERO coverage. These tests exercise the
safety-critical paths against a tmp state dir:

  * `rollback_model` promotes the *previous good* model to active without
    destroying it, preserves the displaced (bad) active as `model.bad.json`,
    and is a no-op (returns False) when there is no `prev`.
  * `maybe_update_model` rejects a checksum mismatch / corrupt body and never
    swaps it into `model.json`, and handles the `file://` path.
  * `ensure_pinned_model` refuses when neither active nor prev matches the pin.
"""

from __future__ import annotations

import json
import os

import pytest

from apps.agent.solen_agent.runtime import updater


@pytest.fixture
def state(tmp_path, monkeypatch):
    """Point updater's state_dir at a tmp directory."""
    d = tmp_path / 'state'
    d.mkdir()
    monkeypatch.setattr(updater, '_state_dir', lambda: str(d))
    return d


def _valid_model_bytes(tag: str = 'a') -> bytes:
    return json.dumps(
        {'feature_names': ['f1'], 'weights': [0.5], 'bias': 0.0, 'tag': tag}
    ).encode('utf-8')


# --------------------------------------------------------------------------
# Finding 1: rollback
# --------------------------------------------------------------------------

def test_rollback_promotes_prev_good_and_preserves_bad(state):
    active = state / 'model.json'
    prev = state / 'model.prev.json'
    active.write_bytes(_valid_model_bytes('bad-new'))
    prev.write_bytes(_valid_model_bytes('good-old'))

    assert updater.rollback_model() is True

    # The good old model is now active.
    assert json.loads(active.read_bytes())['tag'] == 'good-old'
    # The displaced bad model is preserved for forensics, not destroyed.
    bad = state / 'model.bad.json'
    assert bad.is_file()
    assert json.loads(bad.read_bytes())['tag'] == 'bad-new'
    # prev was moved into active, so it no longer exists.
    assert not prev.is_file()


def test_rollback_no_prev_is_noop_returns_false(state):
    active = state / 'model.json'
    active.write_bytes(_valid_model_bytes('only-active'))
    errors = []

    assert updater.rollback_model(on_error=lambda k, d: errors.append(k)) is False
    # Active is untouched; no prev means nothing to roll back to.
    assert json.loads(active.read_bytes())['tag'] == 'only-active'
    assert 'rollback_missing_prev' in errors


# --------------------------------------------------------------------------
# Finding 2/3: integrity-gated install + atomic swap + prev backup (file://)
# --------------------------------------------------------------------------

def test_file_url_installs_and_backs_up_prev(state, tmp_path):
    active = state / 'model.json'
    active.write_bytes(_valid_model_bytes('old'))

    src = tmp_path / 'new_model.json'
    src.write_bytes(_valid_model_bytes('new'))

    ok = updater.maybe_update_model(cfg={'model_url': 'file://' + str(src)})
    assert ok is True
    assert json.loads(active.read_bytes())['tag'] == 'new'
    # The old active was preserved as prev (atomic swap + backup).
    prev = state / 'model.prev.json'
    assert prev.is_file()
    assert json.loads(prev.read_bytes())['tag'] == 'old'


def test_file_url_checksum_mismatch_does_not_install(state, tmp_path):
    active = state / 'model.json'
    active.write_bytes(_valid_model_bytes('old'))

    src = tmp_path / 'new_model.json'
    src.write_bytes(_valid_model_bytes('new'))

    errors = []
    ok = updater.maybe_update_model(
        cfg={'model_url': 'file://' + str(src), 'model_sha256': 'deadbeef' * 8},
        on_error=lambda k, d: errors.append(k),
    )
    assert ok is False
    # Active is unchanged; the mismatched payload never reached model.json.
    assert json.loads(active.read_bytes())['tag'] == 'old'
    assert 'update_file_error' in errors


def test_file_url_corrupt_body_without_checksum_not_installed(state, tmp_path):
    active = state / 'model.json'
    active.write_bytes(_valid_model_bytes('old'))

    # Garbage that is neither valid JSON nor a model.
    src = tmp_path / 'new_model.json'
    src.write_bytes(b'not json at all')

    ok = updater.maybe_update_model(cfg={'model_url': 'file://' + str(src)})
    assert ok is False
    # No checksum configured, structural validation rejects the corrupt body.
    assert json.loads(active.read_bytes())['tag'] == 'old'


def test_file_url_valid_json_missing_fields_not_installed(state, tmp_path):
    active = state / 'model.json'
    active.write_bytes(_valid_model_bytes('old'))

    # Parses as JSON but lacks feature_names/weights.
    src = tmp_path / 'new_model.json'
    src.write_bytes(json.dumps({'hello': 'world'}).encode('utf-8'))

    ok = updater.maybe_update_model(cfg={'model_url': 'file://' + str(src)})
    assert ok is False
    assert json.loads(active.read_bytes())['tag'] == 'old'


# --------------------------------------------------------------------------
# Finding 2: swap order never leaves model.json absent + dir is fsync'd
# --------------------------------------------------------------------------

def test_install_never_leaves_model_absent_on_crash(state, tmp_path, monkeypatch):
    """Simulate a crash after the prev-backup but before the final swap:
    model.json must still exist with the OLD content (never absent)."""
    active = state / 'model.json'
    active.write_bytes(_valid_model_bytes('old'))
    src = tmp_path / 'new_model.json'
    src.write_bytes(_valid_model_bytes('new'))

    # Crash exactly at the final atomic swap.
    def _boom(dest):
        raise RuntimeError('crash mid-swap')

    monkeypatch.setattr(updater, '_install_new_model', _boom)
    ok = updater.maybe_update_model(cfg={'model_url': 'file://' + str(src)})
    assert ok is False
    # The active model is still present and intact — never a window with
    # no model.json.
    assert active.is_file()
    assert json.loads(active.read_bytes())['tag'] == 'old'


def test_install_fsyncs_directory_after_final_swap(state, tmp_path, monkeypatch):
    """The directory containing model.json must be fsync'd after the rename
    so the swap is durable (Finding 2)."""
    active = state / 'model.json'
    active.write_bytes(_valid_model_bytes('old'))
    src = tmp_path / 'new_model.json'
    src.write_bytes(_valid_model_bytes('new'))

    synced_dirs = []
    real_open = os.open

    def _tracking_open(path, flags, *a, **k):
        fd = real_open(path, flags, *a, **k)
        if flags == os.O_RDONLY and os.path.isdir(path):
            synced_dirs.append(os.path.abspath(path))
        return fd

    monkeypatch.setattr(updater.os, 'open', _tracking_open)
    ok = updater.maybe_update_model(cfg={'model_url': 'file://' + str(src)})
    assert ok is True
    assert os.path.abspath(str(state)) in synced_dirs


# --------------------------------------------------------------------------
# Finding 2: HTTP resume / checksum mismatch discards .part
# --------------------------------------------------------------------------

class _FakeResp:
    def __init__(self, body: bytes, status_code: int = 200):
        self._body = body
        self.status_code = status_code

    def __enter__(self):
        return self

    def __exit__(self, *a):
        return False

    def iter_content(self, chunk_size=65536):
        yield self._body

    def raise_for_status(self):
        raise RuntimeError(f'status {self.status_code}')


def test_http_checksum_mismatch_discards_part_and_does_not_swap(state, monkeypatch):
    active = state / 'model.json'
    active.write_bytes(_valid_model_bytes('old'))
    part = state / 'model.json.part'

    monkeypatch.setattr(
        updater.requests,
        'get',
        lambda *a, **k: _FakeResp(b'corrupt-bytes'),
    )
    monkeypatch.setattr(updater.time, 'sleep', lambda *_: None)

    errors = []
    ok = updater.maybe_update_model(
        cfg={'model_url': 'https://example/model', 'model_sha256': 'aa' * 32},
        on_error=lambda k, d: errors.append(k),
    )
    assert ok is False
    # Active untouched, .part discarded on mismatch.
    assert json.loads(active.read_bytes())['tag'] == 'old'
    assert not part.is_file()
    assert 'update_http_error' in errors


@pytest.mark.skipif(os.name != 'posix', reason='POSIX file modes only')
def test_resumed_part_file_is_owner_only(state, monkeypatch):
    """Finding 5: the in-progress .part download must be 0600, not created
    world-readable under the umask while the model bytes stream."""
    active = state / 'model.json'
    active.write_bytes(_valid_model_bytes('old'))
    part = state / 'model.json.part'
    body = _valid_model_bytes('http-new')

    captured = {}

    class _CapturingResp(_FakeResp):
        def iter_content(self, chunk_size=65536):
            # Observe the .part mode WHILE it's open and partially written.
            captured['mode'] = oct(os.stat(str(part)).st_mode & 0o777)
            yield self._body

    monkeypatch.setattr(updater.requests, 'get', lambda *a, **k: _CapturingResp(body))
    monkeypatch.setattr(updater.time, 'sleep', lambda *_: None)

    # Network fetch now requires https + a verified checksum (Finding 7).
    ok = updater.maybe_update_model(
        cfg={'model_url': 'https://example/model', 'model_sha256': _sha(body)}
    )
    assert ok is True
    # While streaming, the partial was owner-only.
    assert captured['mode'] == '0o600'


@pytest.mark.skipif(os.name != 'posix', reason='POSIX file modes only')
def test_prev_backup_is_owner_only(state, tmp_path):
    """Finding 2: model.prev.json is written via shutil.copyfile (which
    leaves it world-readable 0644 under the umask). For consistency with the
    0600-hardened active model.json it must be chmod'd to 0600 after backup."""
    active = state / 'model.json'
    active.write_bytes(_valid_model_bytes('old'))
    # Force a permissive umask so an unhardened copy would land at 0644.
    old_umask = os.umask(0o022)
    try:
        active.chmod(0o644)
        src = tmp_path / 'new_model.json'
        src.write_bytes(_valid_model_bytes('new'))
        ok = updater.maybe_update_model(cfg={'model_url': 'file://' + str(src)})
        assert ok is True
    finally:
        os.umask(old_umask)
    prev = state / 'model.prev.json'
    assert prev.is_file()
    assert oct(os.stat(str(prev)).st_mode & 0o777) == '0o600'


def test_http_success_installs_and_fsyncs(state, monkeypatch):
    active = state / 'model.json'
    active.write_bytes(_valid_model_bytes('old'))
    body = _valid_model_bytes('http-new')

    monkeypatch.setattr(updater.requests, 'get', lambda *a, **k: _FakeResp(body))
    monkeypatch.setattr(updater.time, 'sleep', lambda *_: None)

    # https + verified checksum is the only accepted network install (Finding 7).
    ok = updater.maybe_update_model(
        cfg={'model_url': 'https://example/model', 'model_sha256': _sha(body)}
    )
    assert ok is True
    assert json.loads(active.read_bytes())['tag'] == 'http-new'
    # Partial cleaned up after the swap.
    assert not (state / 'model.json.part').is_file()


def test_http_scheme_refused(state, monkeypatch):
    """Finding 7: a plaintext http:// model source is refused (fail closed)."""
    active = state / 'model.json'
    active.write_bytes(_valid_model_bytes('old'))
    called = {'get': False}

    def _boom(*a, **k):
        called['get'] = True
        raise AssertionError('http fetch must never be attempted')

    monkeypatch.setattr(updater.requests, 'get', _boom)
    errors = []
    ok = updater.maybe_update_model(
        cfg={'model_url': 'http://example/model', 'model_sha256': 'aa' * 32},
        on_error=lambda k, d: errors.append(k),
    )
    assert ok is False
    assert called['get'] is False
    assert 'update_insecure_scheme' in errors
    # Active model untouched.
    assert json.loads(active.read_bytes())['tag'] == 'old'


def test_https_without_checksum_refused(state, monkeypatch):
    """Finding 7: a network source with no verified sha256 is fail-closed —
    structural validation is not integrity."""
    active = state / 'model.json'
    active.write_bytes(_valid_model_bytes('old'))

    def _boom(*a, **k):
        raise AssertionError('fetch must never be attempted without a checksum')

    monkeypatch.setattr(updater.requests, 'get', _boom)
    errors = []
    ok = updater.maybe_update_model(
        cfg={'model_url': 'https://example/model'},
        on_error=lambda k, d: errors.append(k),
    )
    assert ok is False
    assert 'update_missing_checksum' in errors
    assert json.loads(active.read_bytes())['tag'] == 'old'


# --------------------------------------------------------------------------
# Finding 1 context: ensure_pinned_model
# --------------------------------------------------------------------------

def _sha(b: bytes) -> str:
    return updater._sha256_bytes(b)


def test_ensure_pinned_active_matches_is_ok(state):
    body = _valid_model_bytes('pinned')
    (state / 'model.json').write_bytes(body)
    assert updater.ensure_pinned_model(cfg={'pinned_model_sha256': _sha(body)}) is True


def test_ensure_pinned_promotes_prev_when_active_wrong(state):
    good = _valid_model_bytes('pinned')
    (state / 'model.json').write_bytes(_valid_model_bytes('drifted'))
    (state / 'model.prev.json').write_bytes(good)

    assert updater.ensure_pinned_model(cfg={'pinned_model_sha256': _sha(good)}) is True
    # prev got promoted to active.
    assert _sha((state / 'model.json').read_bytes()) == _sha(good)


def test_ensure_pinned_refuses_when_neither_matches(state):
    (state / 'model.json').write_bytes(_valid_model_bytes('a'))
    (state / 'model.prev.json').write_bytes(_valid_model_bytes('b'))

    errors = []
    ok = updater.ensure_pinned_model(
        cfg={'pinned_model_sha256': _sha(_valid_model_bytes('pinned'))},
        on_error=lambda k, d: errors.append(k),
    )
    assert ok is False
    assert 'pin_missing_version' in errors


def test_ensure_pinned_no_pin_configured_is_ok(state, monkeypatch):
    monkeypatch.delenv('SOLEN_MODEL_PIN_SHA256', raising=False)
    assert updater.ensure_pinned_model(cfg={}) is True


def test_write_atomic_fsyncs_before_replace(state, monkeypatch):
    """_write_atomic flushes + fsyncs the file and the containing dir."""
    fsynced = []
    real_fsync = os.fsync
    monkeypatch.setattr(
        updater.os, 'fsync', lambda fd: (fsynced.append(fd), real_fsync(fd))[1]
    )
    dest = str(state / 'model.json')
    updater._write_atomic(dest, _valid_model_bytes('x'))
    # At least the file fd and the dir fd were fsynced.
    assert len(fsynced) >= 2
    assert json.loads((state / 'model.json').read_bytes())['tag'] == 'x'
