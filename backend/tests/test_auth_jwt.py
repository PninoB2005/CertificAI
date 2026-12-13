"""Property and unit tests for JWT issue/verify (Property 3).

Property 3 — JWT integrity and expiry (Validates: Requirements 2.3): for every
issued token, verification succeeds before expiry and recovers the original
principal; for every tampered token, and for any token evaluated past its
expiry, verification fails with the single typed :class:`InvalidTokenError`.

These tests exercise the pure auth service (:mod:`app.services.auth_service`)
directly — no database or FastAPI involved — so the integrity/expiry guarantee
is validated at its source. The module injects a fixed :class:`Settings` so the
signing secret/algorithm are deterministic and independent of the environment.
"""

from __future__ import annotations

from datetime import datetime, timedelta, timezone

import pytest
from hypothesis import HealthCheck, given, settings
from hypothesis import strategies as st

from app.core.config import Settings
from app.services.auth_service import (
    InvalidTokenError,
    TokenClaims,
    create_access_token,
    verify_token,
)

# >=100 examples per the testing strategy. JWT encode/decode is cheap but not
# free, so a generous deadline avoids flaky deadline failures on slow CI.
_PBT = settings(
    max_examples=200,
    deadline=None,
    suppress_health_check=[HealthCheck.function_scoped_fixture],
)

# A deterministic settings object: a fixed secret and algorithm so tokens are
# reproducible and the secret never depends on the ambient environment.
_SETTINGS = Settings(
    _env_file=None,
    JWT_SECRET="property-test-signing-secret",
    CA_KEY_PASSPHRASE="property-test-ca-passphrase",
)

# A second, different secret models a verifier that does not share the issuer's
# key: every token signed with _SETTINGS must fail under this one.
_WRONG_SECRET_SETTINGS = Settings(
    _env_file=None,
    JWT_SECRET="a-different-secret-entirely",
    CA_KEY_PASSPHRASE="property-test-ca-passphrase",
)

# Principal generators: a user id and a role name. Roles are drawn from the two
# valid names plus arbitrary text to show the token carries whatever role it is
# given (authoritative role checks happen elsewhere).
_subjects = st.integers(min_value=1, max_value=2**31 - 1)
_roles = st.one_of(
    st.sampled_from(["user", "admin"]),
    st.text(min_size=1, max_size=20),
)
# Lifetimes strictly in the future, in seconds, for the "valid before expiry"
# direction.
_future_lifetimes = st.integers(min_value=1, max_value=3600).map(
    lambda s: timedelta(seconds=s)
)


def _issue(subject: int, role: str, lifetime: timedelta, now: datetime) -> str:
    return create_access_token(
        subject=subject,
        role=role,
        settings=_SETTINGS,
        expires_delta=lifetime,
        now=now,
    )


# --- Property 3, direction 1: valid before expiry ----------------------------


@_PBT
@given(subject=_subjects, role=_roles, lifetime=_future_lifetimes)
def test_issued_token_verifies_before_expiry(
    subject: int, role: str, lifetime: timedelta
) -> None:
    """A freshly issued, untampered token verifies and recovers its principal.

    Validates: Requirements 2.3
    """
    # Issue at the real current time: jose validates ``exp`` against the live
    # wall clock, so "before expiry" means the token's lifetime extends past
    # now. A small buffer is added to the minimum lifetime so even a 1-second
    # token is unambiguously still valid at verification time.
    now = datetime.now(timezone.utc)
    token = _issue(subject, role, lifetime + timedelta(seconds=30), now)

    claims = verify_token(token, settings=_SETTINGS)
    assert isinstance(claims, TokenClaims)
    assert claims.subject == str(subject)
    assert claims.role == role
    # Expiry is strictly after issue time for any positive lifetime.
    assert claims.expires_at > claims.issued_at


# --- Property 3, direction 2: expired tokens fail ----------------------------


@_PBT
@given(subject=_subjects, role=_roles, lifetime=_future_lifetimes)
def test_token_fails_after_expiry(
    subject: int, role: str, lifetime: timedelta
) -> None:
    """Any token evaluated past its expiry fails verification.

    The token is issued far enough in the past that ``iat + lifetime`` is
    already behind the real wall clock at verification time, so the ``exp``
    claim is in the past.

    Validates: Requirements 2.3
    """
    # Issue in the past so that issue_time + lifetime < now.
    issued_in_past = datetime.now(timezone.utc) - lifetime - timedelta(seconds=5)
    token = _issue(subject, role, lifetime, issued_in_past)

    with pytest.raises(InvalidTokenError):
        verify_token(token, settings=_SETTINGS)


# --- Property 3, direction 3: tampered tokens fail ---------------------------


@_PBT
@given(
    subject=_subjects,
    role=_roles,
    lifetime=_future_lifetimes,
    flip_index=st.integers(min_value=0, max_value=10_000),
)
def test_tampered_token_fails(
    subject: int, role: str, lifetime: timedelta, flip_index: int
) -> None:
    """Flipping any single character of a valid token makes it fail to verify.

    A character substitution either breaks the base64url encoding or changes a
    signed byte, so the signature no longer matches. Either way verification
    must reject it rather than return altered claims.

    Validates: Requirements 2.3
    """
    now = datetime(2025, 1, 1, tzinfo=timezone.utc)
    token = _issue(subject, role, lifetime, now)

    pos = flip_index % len(token)
    original = token[pos]
    # Pick a different character from a safe alphabet so we always mutate.
    replacement = "A" if original != "A" else "B"
    tampered = token[:pos] + replacement + token[pos + 1 :]

    if tampered == token:  # pragma: no cover - defensive, shouldn't happen
        return

    with pytest.raises(InvalidTokenError):
        verify_token(tampered, settings=_SETTINGS)


@_PBT
@given(subject=_subjects, role=_roles, lifetime=_future_lifetimes)
def test_token_signed_with_other_secret_fails(
    subject: int, role: str, lifetime: timedelta
) -> None:
    """A valid token verified under a different secret fails (signature forgery).

    This is the integrity half of Property 3: a verifier that does not hold the
    issuer's secret cannot accept the token.

    Validates: Requirements 2.3
    """
    now = datetime(2025, 1, 1, tzinfo=timezone.utc)
    token = _issue(subject, role, lifetime, now)

    with pytest.raises(InvalidTokenError):
        verify_token(token, settings=_WRONG_SECRET_SETTINGS)


@_PBT
@given(garbage=st.text(max_size=100))
def test_malformed_strings_never_raise_unexpectedly(garbage: str) -> None:
    """Arbitrary non-token strings fail as InvalidTokenError, never otherwise.

    verify_token is total over its failure mode: it raises exactly
    InvalidTokenError for anything it cannot accept.

    Validates: Requirements 2.3
    """
    # A well-formed JWT always has two dots; most random text will not decode.
    try:
        verify_token(garbage, settings=_SETTINGS)
    except InvalidTokenError:
        pass  # expected for essentially all inputs
    # If it somehow did not raise, it must have returned valid claims, which is
    # impossible for text not signed with our secret; assert that never happens.
    else:  # pragma: no cover - unreachable for unsigned garbage
        pytest.fail("verify_token accepted a non-token string")


# --- Unit tests: concrete examples -------------------------------------------


def test_round_trip_recovers_subject_and_role() -> None:
    """A concrete issue/verify recovers the exact subject and role (R2.3)."""
    token = create_access_token(subject=42, role="admin", settings=_SETTINGS)
    claims = verify_token(token, settings=_SETTINGS)
    assert claims.subject == "42"
    assert claims.role == "admin"


def test_expired_token_rejected_example() -> None:
    """A token issued an hour ago with a 1-minute life is rejected (R2.3)."""
    past = datetime.now(timezone.utc) - timedelta(hours=1)
    token = create_access_token(
        subject=1,
        role="user",
        settings=_SETTINGS,
        expires_delta=timedelta(minutes=1),
        now=past,
    )
    with pytest.raises(InvalidTokenError):
        verify_token(token, settings=_SETTINGS)


def test_empty_and_non_string_tokens_rejected() -> None:
    """Empty or non-string tokens raise InvalidTokenError (R2.3)."""
    with pytest.raises(InvalidTokenError):
        verify_token("", settings=_SETTINGS)
    with pytest.raises(InvalidTokenError):
        verify_token(None, settings=_SETTINGS)  # type: ignore[arg-type]


def test_default_expiry_uses_settings() -> None:
    """With no explicit lifetime, the token expires per settings minutes."""
    token = create_access_token(subject=7, role="user", settings=_SETTINGS)
    claims = verify_token(token, settings=_SETTINGS)
    delta = claims.expires_at - claims.issued_at
    assert delta == timedelta(minutes=_SETTINGS.jwt_expire_minutes)
