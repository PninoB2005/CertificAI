"""Property 13 — Certificate status precedence.

For every ``(in_crl, expires_at, now)``, the computed certificate status is
``"revoked"`` if the certificate is in the CRL, otherwise ``"expired"`` if
``now`` is strictly past ``expires_at``, otherwise ``"valid"`` — a fixed
precedence ``revoked > expired > valid`` (R7.3, R10.4).

Validates: Requirements 7.3, 10.4

These tests exercise the pure
:func:`app.services.certificate_service.compute_status` directly — no database
or FastAPI involved — so the status rule is validated at its source. Every
persisted-status accessor (``status_of``) defers to this function, so pinning
its behaviour here pins the behaviour of status everywhere it is reported.
"""

from __future__ import annotations

from datetime import datetime, timedelta, timezone

from hypothesis import given, settings
from hypothesis import strategies as st

from app.services.certificate_service import (
    STATUS_EXPIRED,
    STATUS_REVOKED,
    STATUS_VALID,
    compute_status,
)

# >=100 examples per the testing strategy. ``compute_status`` is pure and cheap,
# so a generous count is effectively free; the deadline is disabled to avoid
# flakiness under a loaded scheduler.
_PBT = settings(max_examples=300, deadline=None)

# Datetimes spanning a wide, realistic window so ``now`` lands before, on, and
# after ``expires_at`` across examples. ``timezones=st.none()`` keeps Hypothesis
# from attaching arbitrary zones; aware/naive mixing is covered explicitly in a
# dedicated test below rather than left to chance.
_datetimes = st.datetimes(
    min_value=datetime(2000, 1, 1),
    max_value=datetime(2100, 1, 1),
)


def _aware(dt: datetime) -> datetime:
    """Tag a naive datetime as UTC (mirrors the service's normalisation)."""
    return dt.replace(tzinfo=timezone.utc)


# --- Property 13: the full precedence rule, over independent inputs ----------


@_PBT
@given(in_crl=st.booleans(), expires_at=_datetimes, now=_datetimes)
def test_status_matches_precedence_rule(
    in_crl: bool, expires_at: datetime, now: datetime
) -> None:
    """``compute_status`` equals the reference precedence over all inputs.

    The reference is the specification verbatim: revoked if in the CRL, else
    expired if ``now > expires_at``, else valid. The result is always exactly one
    of the three literals.

    Validates: Requirements 7.3, 10.4
    """
    status = compute_status(in_crl, _aware(expires_at), _aware(now))

    if in_crl:
        expected = STATUS_REVOKED
    elif _aware(now) > _aware(expires_at):
        expected = STATUS_EXPIRED
    else:
        expected = STATUS_VALID

    assert status == expected
    assert status in (STATUS_REVOKED, STATUS_EXPIRED, STATUS_VALID)


# --- Property 13, direction: revocation dominates regardless of dates --------


@_PBT
@given(expires_at=_datetimes, now=_datetimes)
def test_in_crl_always_revoked(expires_at: datetime, now: datetime) -> None:
    """A CRL member is ``revoked`` whatever the expiry/now relationship (R10.4).

    Revocation takes precedence over expiry, so an in-CRL certificate reports
    ``revoked`` even when it is also past its expiry.

    Validates: Requirements 7.3, 10.4
    """
    assert (
        compute_status(True, _aware(expires_at), _aware(now)) == STATUS_REVOKED
    )


# --- Property 13, direction: not revoked -> strict expiry boundary -----------


@_PBT
@given(expires_at=_datetimes, delta_seconds=st.integers(min_value=1, max_value=10**9))
def test_not_in_crl_past_expiry_is_expired(
    expires_at: datetime, delta_seconds: int
) -> None:
    """When not revoked and ``now`` is strictly after expiry, status is expired.

    Validates: Requirements 7.3
    """
    now = _aware(expires_at) + timedelta(seconds=delta_seconds)
    assert compute_status(False, _aware(expires_at), now) == STATUS_EXPIRED


@_PBT
@given(expires_at=_datetimes, delta_seconds=st.integers(min_value=0, max_value=10**9))
def test_not_in_crl_at_or_before_expiry_is_valid(
    expires_at: datetime, delta_seconds: int
) -> None:
    """When not revoked and ``now <= expires_at``, status is valid.

    The expiry comparison is strict, so the exact expiry instant
    (``delta_seconds == 0``) is still valid.

    Validates: Requirements 7.3
    """
    now = _aware(expires_at) - timedelta(seconds=delta_seconds)
    assert compute_status(False, _aware(expires_at), now) == STATUS_VALID


# --- Totality over mixed naive/aware datetimes -------------------------------


@_PBT
@given(
    in_crl=st.booleans(),
    expires_at=_datetimes,
    now=_datetimes,
    expires_aware=st.booleans(),
    now_aware=st.booleans(),
)
def test_total_over_mixed_tz_awareness(
    in_crl: bool,
    expires_at: datetime,
    now: datetime,
    expires_aware: bool,
    now_aware: bool,
) -> None:
    """The function never raises for any mix of naive/aware datetime inputs.

    Naive datetimes are treated as UTC, so the result agrees with the
    all-aware computation regardless of which inputs carried a tzinfo.

    Validates: Requirements 7.3, 10.4
    """
    exp_in = _aware(expires_at) if expires_aware else expires_at
    now_in = _aware(now) if now_aware else now

    status = compute_status(in_crl, exp_in, now_in)
    reference = compute_status(in_crl, _aware(expires_at), _aware(now))
    assert status == reference


# --- Unit tests: concrete boundary examples ----------------------------------


def test_exact_expiry_instant_is_valid() -> None:
    """At the exact expiry instant the certificate is still valid (R7.3)."""
    t = datetime(2030, 6, 1, 12, 0, 0, tzinfo=timezone.utc)
    assert compute_status(False, t, t) == STATUS_VALID


def test_one_second_past_expiry_is_expired() -> None:
    """One second past expiry flips to expired (R7.3)."""
    exp = datetime(2030, 6, 1, 12, 0, 0, tzinfo=timezone.utc)
    assert (
        compute_status(False, exp, exp + timedelta(seconds=1)) == STATUS_EXPIRED
    )


def test_revoked_beats_expired() -> None:
    """A revoked, long-expired certificate reports revoked, not expired (R10.4)."""
    exp = datetime(2000, 1, 1, tzinfo=timezone.utc)
    now = datetime(2030, 1, 1, tzinfo=timezone.utc)
    assert compute_status(True, exp, now) == STATUS_REVOKED


def test_valid_in_the_future_window() -> None:
    """A not-revoked certificate with expiry in the future is valid (R7.3)."""
    now = datetime(2025, 1, 1, tzinfo=timezone.utc)
    exp = datetime(2026, 1, 1, tzinfo=timezone.utc)
    assert compute_status(False, exp, now) == STATUS_VALID
