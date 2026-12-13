"""Property 12 — PKCS#8 encryption round trip, wrong password fails.

For every generated key pair (RSA-2048 and EC-P256) and policy-valid password,
encrypting the private key to PKCS#8 and decrypting with the *correct* password
yields a key whose public key matches the original, and decrypting with any
*wrong* password fails. This exercises the encrypt/decrypt half of
``CryptoService`` that user key downloads (R6.3) and signing (R11.2) depend on.

Validates: Requirements 6.3, 11.2

Performance note: RSA-2048 key generation is expensive, so the test draws from
a small pool of keys generated once at import time rather than generating a key
per Hypothesis example. The password *space* is explored freely across >=100
examples; the key *space* is sampled from the pool. ``deadline=None`` avoids
spurious timeouts from the still-nontrivial PKCS#8 KDF work.
"""

from __future__ import annotations

import string

from hypothesis import HealthCheck, given, settings
from hypothesis import strategies as st

from app.core.security import MAX_LENGTH, MIN_LENGTH, is_password_valid
from app.services.crypto_service import (
    CryptoError,
    decrypt_private_key,
    encrypt_private_key,
    generate_ec_key,
    generate_rsa_key,
    public_keys_match,
)

# --- Key pool ----------------------------------------------------------------
# Generate a handful of each key type once. Each example samples from this pool,
# keeping total runtime bounded while still covering both algorithms and several
# distinct keys. RSA-2048 generation dominates cost, so the RSA pool is small.
_RSA_KEYS = [generate_rsa_key() for _ in range(2)]
_EC_KEYS = [generate_ec_key() for _ in range(3)]
_KEY_POOL = _RSA_KEYS + _EC_KEYS

_keys = st.sampled_from(_KEY_POOL)

# --- Password generators -----------------------------------------------------
_SYMBOL_CHARS = "!@#$%^&*()-_=+[]{};:,.<>/?|~`\"'\\"

# Policy-valid passwords: one of each required character class plus filler,
# length within [MIN_LENGTH, MAX_LENGTH]. ``filter`` is a cheap safety net in
# case a generated candidate slips the policy (it rarely fires).
_valid_password = (
    st.builds(
        lambda lo, up, di, sy, extra: lo + up + di + sy + extra,
        st.text(alphabet=string.ascii_lowercase, min_size=1, max_size=4),
        st.text(alphabet=string.ascii_uppercase, min_size=1, max_size=4),
        st.text(alphabet=string.digits, min_size=1, max_size=4),
        st.text(alphabet=_SYMBOL_CHARS, min_size=1, max_size=4),
        st.text(
            alphabet=string.ascii_letters + string.digits + _SYMBOL_CHARS,
            min_size=MIN_LENGTH,
            max_size=40,
        ),
    )
    .map(lambda s: s[:MAX_LENGTH])
    .filter(is_password_valid)
)

# Arbitrary non-empty passwords, used to build a *different* wrong password.
_any_password = st.text(min_size=1, max_size=40)

_PBT = settings(
    max_examples=120,
    deadline=None,
    suppress_health_check=[HealthCheck.too_slow, HealthCheck.data_too_large],
)


# --- Property 12 -------------------------------------------------------------


@_PBT
@given(key=_keys, password=_valid_password)
def test_pkcs8_roundtrip_with_correct_password(key, password: str) -> None:
    """Encrypt then decrypt with the correct password recovers the key.

    The decrypted key's public half matches the original's, for both RSA and EC.

    Validates: Requirements 6.3, 11.2
    """
    assert is_password_valid(password)

    encrypted = encrypt_private_key(key, password)
    # The serialized blob is an encrypted PKCS#8 PEM, not a plaintext key.
    assert b"ENCRYPTED PRIVATE KEY" in encrypted

    recovered = decrypt_private_key(encrypted, password)
    assert public_keys_match(recovered.public_key(), key.public_key())


@_PBT
@given(key=_keys, password=_valid_password, wrong=_any_password)
def test_pkcs8_wrong_password_fails(key, password: str, wrong: str) -> None:
    """Decryption with any password other than the correct one fails.

    Validates: Requirements 6.3, 11.2
    """
    # Ensure the two passwords differ; if the draw collided, perturb the wrong
    # one so it is genuinely incorrect.
    if wrong == password:
        wrong = wrong + "x"

    encrypted = encrypt_private_key(key, password)

    try:
        decrypt_private_key(encrypted, wrong)
    except CryptoError:
        pass  # expected: a wrong password cannot decrypt the key
    else:
        raise AssertionError("decryption succeeded with a wrong password")


# --- Unit tests: representative examples per algorithm -----------------------


def test_rsa_roundtrip_example() -> None:
    """A concrete RSA key round-trips under a known-good password (R6.3/R11.2)."""
    key = _RSA_KEYS[0]
    pwd = "Correct-Horse-1!"
    assert is_password_valid(pwd)
    recovered = decrypt_private_key(encrypt_private_key(key, pwd), pwd)
    assert public_keys_match(recovered.public_key(), key.public_key())


def test_ec_roundtrip_example() -> None:
    """A concrete EC-P256 key round-trips under a known-good password."""
    key = _EC_KEYS[0]
    pwd = "Correct-Horse-1!"
    recovered = decrypt_private_key(encrypt_private_key(key, pwd), pwd)
    assert public_keys_match(recovered.public_key(), key.public_key())


def test_wrong_password_raises_cryptoerror() -> None:
    """A wrong password produces a uniform CryptoError, not a raw ValueError."""
    key = _EC_KEYS[0]
    encrypted = encrypt_private_key(key, "Correct-Horse-1!")
    import pytest

    with pytest.raises(CryptoError):
        decrypt_private_key(encrypted, "Wrong-Horse-2!")


def test_empty_password_rejected_on_encrypt() -> None:
    """Encrypting with an empty password is refused (never silently plaintext)."""
    import pytest

    with pytest.raises(CryptoError):
        encrypt_private_key(_EC_KEYS[0], "")
