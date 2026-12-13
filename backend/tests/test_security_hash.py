"""Property and unit tests for the Argon2id password hash wrapper.

Property 1 — Password hash round trip and non-recovery (Validates: Requirements
1.2): for every password string, ``verify(hash(p), p)`` is true,
``verify(hash(p), p2)`` is false for any ``p2 != p``, and the stored hash never
equals the plaintext.
"""

from __future__ import annotations

from hypothesis import HealthCheck, given, settings
from hypothesis import strategies as st

from app.core.security import hash_password, verify_password

# Argon2 cost parameters make each hash deliberately slow; cap the example count
# at the spec minimum (>=100) and relax the per-example deadline so timing does
# not flake the property.
_PBT = settings(
    max_examples=100,
    deadline=None,
    suppress_health_check=[HealthCheck.too_slow],
)

# Passwords are arbitrary text, including unicode and control characters. The
# hash wrapper makes no policy assumptions, so the generator does not either.
_passwords = st.text(min_size=0, max_size=256)


@_PBT
@given(password=_passwords)
def test_hash_round_trip_and_non_recovery(password: str) -> None:
    """verify succeeds for the right password and the hash hides the plaintext.

    Validates: Requirements 1.2
    """
    hashed = hash_password(password)

    # Round trip: the original password verifies against its own hash.
    assert verify_password(hashed, password) is True

    # Non-recovery: the stored hash is never the plaintext itself. Argon2id
    # stores a salted digest in PHC format, so the hash is both longer than a
    # typical password and prefixed with the scheme marker. (A short plaintext
    # can incidentally appear as a base64 substring of the digest, so a bare
    # substring check is not a sound non-recovery test; equality is.)
    assert hashed != password
    assert hashed.startswith("$argon2id$")


@_PBT
@given(data=st.data())
def test_verify_rejects_a_different_password(data: st.DataObject) -> None:
    """verify(hash(p), p2) is false for any p2 != p.

    Validates: Requirements 1.2
    """
    password = data.draw(_passwords, label="password")
    other = data.draw(_passwords.filter(lambda s: s != password), label="other")

    hashed = hash_password(password)
    assert verify_password(hashed, other) is False


@_PBT
@given(password=_passwords)
def test_hash_is_salted_so_two_hashes_differ(password: str) -> None:
    """Hashing the same password twice yields different hashes (random salt).

    Both still verify, which reinforces non-recovery: the hash is not a
    deterministic function of the plaintext alone.

    Validates: Requirements 1.2
    """
    first = hash_password(password)
    second = hash_password(password)

    assert first != second
    assert verify_password(first, password) is True
    assert verify_password(second, password) is True


def test_hash_uses_argon2id_scheme() -> None:
    """Stored hashes use the Argon2id variant (R1.2)."""
    hashed = hash_password("Correct-Horse-1!")
    assert hashed.startswith("$argon2id$")


def test_verify_is_total_on_malformed_hash() -> None:
    """A corrupt or non-Argon2 hash yields False rather than raising."""
    assert verify_password("not-a-real-hash", "whatever") is False
    assert verify_password("", "whatever") is False
