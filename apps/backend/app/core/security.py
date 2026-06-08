"""Argon2 password / API-key hashing helpers.

All API keys are stored hashed (column `api_key_hash`). The plaintext key is
only returned once — at enrollment — and never persisted server-side. Verify
hashes with `verify_api_key`, which uses argon2's constant-time compare.
"""

from __future__ import annotations

import hashlib
import hmac

from argon2 import PasswordHasher
from argon2.exceptions import (
    InvalidHashError,
    VerificationError,
    VerifyMismatchError,
)

from .config import get_settings


def _hasher() -> PasswordHasher:
    cfg = get_settings()
    return PasswordHasher(
        time_cost=cfg.api_key_hash_time_cost,
        memory_cost=cfg.api_key_hash_memory_cost,
        parallelism=cfg.api_key_hash_parallelism,
    )


def hash_api_key(plaintext: str) -> str:
    """Return an argon2id hash of the API key.

    Raises ValueError if `plaintext` is empty.
    """
    if not plaintext:
        raise ValueError('plaintext must be non-empty')
    return _hasher().hash(plaintext)


def verify_api_key(stored_hash: str, plaintext: str) -> bool:
    """Constant-time verify; never raises on mismatch."""
    if not stored_hash or not plaintext:
        return False
    try:
        return _hasher().verify(stored_hash, plaintext)
    except (VerifyMismatchError, InvalidHashError, VerificationError):
        # `VerificationError` is argon2's base verify exception. A corrupt or
        # otherwise undecodable stored hash raises it directly (not one of the
        # two subclasses), so catching only those previously 500'd auth on a
        # bad row. Catching the base class makes verification fail closed.
        return False


def hash_org_token(plaintext: str) -> str:
    """Return a keyed HMAC-SHA256 hex digest of an org token.

    Org tokens are high-entropy random hex (256 bits, minted via
    `secrets.token_hex(32)`), so a fast keyed hash is sufficient — there is
    nothing to brute-force the way there is for a low-entropy password, and a
    keyed digest stays cheap enough to look up by an indexed column. The HMAC
    key (server *pepper*) means a leaked database alone can't be used to
    recover or replay tokens. When no pepper is configured we fall back to a
    plain SHA-256 so dev/test still get hashing-at-rest (just without the
    pepper's extra protection).

    NOTE: rotating `SOLEN_ORG_TOKEN_PEPPER` invalidates every stored token
    hash — operators must re-issue org tokens after a pepper change.
    """
    pepper = (get_settings().org_token_pepper or '').encode('utf-8')
    data = plaintext.encode('utf-8')
    if pepper:
        return hmac.new(pepper, data, hashlib.sha256).hexdigest()
    return hashlib.sha256(data).hexdigest()


def org_tokens_match(stored_hash: str | None, plaintext: str | None) -> bool:
    """Constant-time compare an incoming org token against a stored hash."""
    if not stored_hash or not plaintext:
        return False
    return hmac.compare_digest(stored_hash, hash_org_token(plaintext))
