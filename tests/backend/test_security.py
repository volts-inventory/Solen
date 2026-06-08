"""argon2 hashing helpers."""

from __future__ import annotations

import pytest

from apps.backend.app.core import security


@pytest.fixture(autouse=True)
def _fast_argon2(monkeypatch):
    """Use minimal argon2 params so tests are fast (still constant-time-correct)."""
    from apps.backend.app.core.config import get_settings
    get_settings.cache_clear()
    monkeypatch.setenv('SOLEN_API_KEY_HASH_TIME_COST', '1')
    monkeypatch.setenv('SOLEN_API_KEY_HASH_MEMORY_COST', '1024')
    monkeypatch.setenv('SOLEN_API_KEY_HASH_PARALLELISM', '1')
    yield
    get_settings.cache_clear()


def test_hash_then_verify_roundtrip():
    h = security.hash_api_key('abc-123')
    assert h.startswith('$argon2')
    assert security.verify_api_key(h, 'abc-123') is True


def test_verify_wrong_key_returns_false_no_raise():
    h = security.hash_api_key('correct-key')
    assert security.verify_api_key(h, 'wrong-key') is False


def test_hash_is_salted_so_same_input_produces_different_hashes():
    h1 = security.hash_api_key('same')
    h2 = security.hash_api_key('same')
    assert h1 != h2
    assert security.verify_api_key(h1, 'same')
    assert security.verify_api_key(h2, 'same')


def test_empty_input_rejected():
    with pytest.raises(ValueError):
        security.hash_api_key('')


def test_verify_empty_or_invalid_hash_returns_false():
    assert security.verify_api_key('', 'something') is False
    assert security.verify_api_key('not-a-hash', 'something') is False
    assert security.verify_api_key('$argon2$garbled', 'something') is False


def test_verify_corrupt_hash_fails_closed_not_500():
    """A structurally-parseable but corrupt argon2 hash makes the underlying
    verify raise `VerificationError` (the base class, not VerifyMismatch /
    InvalidHash). It must fail closed (return False), never propagate and 500
    auth.
    """
    from argon2.exceptions import VerificationError

    # Sanity: this hash actually triggers the base VerificationError, so the
    # test would fail if `verify_api_key` only caught the two subclasses.
    with pytest.raises(VerificationError):
        security._hasher().verify('$argon2id$v=19$m=1024,t=1,p=1$AAAA$BBBB', 'x')

    assert security.verify_api_key('$argon2id$v=19$m=1024,t=1,p=1$AAAA$BBBB', 'x') is False
