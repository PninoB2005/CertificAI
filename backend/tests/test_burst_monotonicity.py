"""Property 28 — Burst monotonicity.

For every user request history, increasing the number of requests within the
configured window does not decrease the computed risk level.

Validates: Requirements 13.3

These tests exercise :class:`app.services.ai_service.AIService` directly — no
database, no FastAPI, and no crypto layer — so Property 28 is validated at its
source while respecting the R13.4 import boundary (task 26.3).

The property is stated as ordinal, non-decreasing monotonicity. Map each risk
level to an ordinal rank ``low < medium < high``. For a fixed base feature
vector and two windowed-request counts ``a <= b`` (every other feature held
equal), the rank of the vector scored with ``requests_in_window = b`` must be
``>=`` the rank of the vector scored with ``requests_in_window = a``.

The generator spans a wide range of ``requests_in_window`` values — below the
configured burst threshold, exactly at it, and well above it (including past
``2 * threshold`` where the burst rule escalates to ``high``) — so the ordering
is checked across every regime of the burst rule (R13.3).
"""

from __future__ import annotations

from hypothesis import given, settings
from hypothesis import strategies as st

from app.core.config import Settings
from app.services.ai_service import (
    RISK_HIGH,
    RISK_LOW,
    RISK_MEDIUM,
    AIService,
    RequestFeatures,
    RiskLevel,
)

# Known, env-independent configuration. Secrets are dummy values; the burst
# threshold and window are fixed so the test does not depend on the ambient
# environment. The model path points at a nonexistent file so the deterministic
# in-memory seeded model is always used.
_BURST_THRESHOLD = 5
_BURST_WINDOW_MINUTES = 10

_TEST_SETTINGS = Settings(
    _env_file=None,
    JWT_SECRET="ai-burst-monotonicity-test-secret",
    CA_KEY_PASSPHRASE="ai-burst-monotonicity-test-ca-passphrase",
    AI_BURST_THRESHOLD=_BURST_THRESHOLD,
    AI_BURST_WINDOW_MINUTES=_BURST_WINDOW_MINUTES,
    AI_MODEL_PATH="./var/does-not-exist-ai-burst-model.joblib",
)

# One shared, deterministically fit service so every example scores against the
# same model (mirrors how the application reuses a single scorer).
_SERVICE = AIService(_TEST_SETTINGS)

# >=100 examples per the testing strategy. Scoring is a cheap deterministic
# transform; the deadline is disabled to avoid flakiness from the one-time model
# fit under a loaded scheduler.
_PBT = settings(max_examples=300, deadline=None)

# Ordinal ranks: low < medium < high.
_RANK: dict[RiskLevel, int] = {RISK_LOW: 0, RISK_MEDIUM: 1, RISK_HIGH: 2}


def _rank(level: RiskLevel) -> int:
    return _RANK[level]


# A wide range of windowed-request counts covering every regime of the burst
# rule: well below the threshold, exactly at it, just over it, and well above
# ``2 * threshold`` where the rule escalates to ``high``. Negative values are
# included as degenerate "below threshold" inputs.
_window_counts = st.one_of(
    st.integers(min_value=-5, max_value=3 * _BURST_THRESHOLD + 20).map(float),
    st.sampled_from(
        [
            0.0,
            float(_BURST_THRESHOLD - 1),
            float(_BURST_THRESHOLD),
            float(_BURST_THRESHOLD + 1),
            float(2 * _BURST_THRESHOLD - 1),
            float(2 * _BURST_THRESHOLD),
            float(2 * _BURST_THRESHOLD + 1),
            float(10 * _BURST_THRESHOLD),
        ]
    ),
)

# Finite, plausible values for the features held constant across a pair. Bounds
# keep them in a realistic range so the pair differs only in requests_in_window.
_account_age = st.floats(min_value=0.0, max_value=2000.0, allow_nan=False)
_total_certificates = st.floats(min_value=0.0, max_value=50.0, allow_nan=False)
_request_hour = st.floats(min_value=0.0, max_value=23.0, allow_nan=False)
_total_requests = st.floats(min_value=0.0, max_value=200.0, allow_nan=False)
_revoked_certificates = st.floats(min_value=0.0, max_value=50.0, allow_nan=False)


@st.composite
def _monotone_pair(draw: st.DrawFn) -> tuple[RequestFeatures, RequestFeatures]:
    """Draw two feature vectors identical except for ``requests_in_window``.

    Returns ``(lo, hi)`` where ``lo.requests_in_window <= hi.requests_in_window``
    and every other feature is equal.
    """
    base = dict(
        account_age_days=draw(_account_age),
        total_certificates=draw(_total_certificates),
        request_hour=draw(_request_hour),
        total_requests=draw(_total_requests),
        revoked_certificates=draw(_revoked_certificates),
    )
    a = draw(_window_counts)
    b = draw(_window_counts)
    lo_count, hi_count = (a, b) if a <= b else (b, a)
    lo = RequestFeatures(requests_in_window=lo_count, **base)
    hi = RequestFeatures(requests_in_window=hi_count, **base)
    return lo, hi


# --- Property 28: ordinal non-decreasing monotonicity in requests_in_window --


@_PBT
@given(pair=_monotone_pair())
def test_risk_is_non_decreasing_in_requests_in_window(
    pair: tuple[RequestFeatures, RequestFeatures],
) -> None:
    """More requests in the window never lowers the risk level.

    For two feature vectors that differ only in ``requests_in_window`` with
    ``lo <= hi``, the risk rank of ``hi`` is ``>=`` the risk rank of ``lo``
    (ordinal monotonicity over ``{low < medium < high}``).

    Validates: Requirements 13.3
    """
    lo, hi = pair
    lo_level = _SERVICE.score_request(lo).risk_level
    hi_level = _SERVICE.score_request(hi).risk_level
    assert _rank(hi_level) >= _rank(lo_level), (
        f"risk decreased: requests_in_window {lo.requests_in_window} -> "
        f"{hi.requests_in_window} gave {lo_level} -> {hi_level}"
    )


@_PBT
@given(
    account_age_days=_account_age,
    total_certificates=_total_certificates,
    request_hour=_request_hour,
    total_requests=_total_requests,
    revoked_certificates=_revoked_certificates,
    counts=st.lists(_window_counts, min_size=2, max_size=8),
)
def test_risk_is_monotone_along_increasing_sequence(
    account_age_days: float,
    total_certificates: float,
    request_hour: float,
    total_requests: float,
    revoked_certificates: float,
    counts: list[float],
) -> None:
    """Scoring a sorted sequence of window counts yields non-decreasing ranks.

    Holding every other feature fixed and sweeping ``requests_in_window`` upward
    produces a non-decreasing sequence of risk ranks — monotonicity along a
    whole chain, not just a single pair.

    Validates: Requirements 13.3
    """
    base = dict(
        account_age_days=account_age_days,
        total_certificates=total_certificates,
        request_hour=request_hour,
        total_requests=total_requests,
        revoked_certificates=revoked_certificates,
    )
    ranks = [
        _rank(
            _SERVICE.score_request(
                RequestFeatures(requests_in_window=c, **base)
            ).risk_level
        )
        for c in sorted(counts)
    ]
    assert all(
        later >= earlier for earlier, later in zip(ranks, ranks[1:])
    ), f"non-monotone ranks {ranks} for counts {sorted(counts)}"


# --- Unit tests: concrete burst-rule boundaries ------------------------------


def _base_features(requests_in_window: float) -> RequestFeatures:
    """A benign base vector parametrised by ``requests_in_window``."""
    return RequestFeatures(
        requests_in_window=requests_in_window,
        account_age_days=300.0,
        total_certificates=2.0,
        request_hour=12.0,
        total_requests=2.0,
        revoked_certificates=0.0,
    )


def test_at_or_below_threshold_is_low_for_benign_base() -> None:
    """A benign request at/below the burst threshold is not escalated."""
    level = _SERVICE.score_request(_base_features(float(_BURST_THRESHOLD)))
    assert level.risk_level == RISK_LOW


def test_just_over_threshold_raises_to_at_least_medium() -> None:
    """Crossing the burst threshold raises risk to at least ``medium``."""
    level = _SERVICE.score_request(_base_features(float(_BURST_THRESHOLD + 1)))
    assert _rank(level.risk_level) >= _rank(RISK_MEDIUM)


def test_well_above_double_threshold_is_high() -> None:
    """A large burst (>= 2x threshold) escalates to ``high``."""
    level = _SERVICE.score_request(_base_features(float(2 * _BURST_THRESHOLD)))
    assert level.risk_level == RISK_HIGH


def test_increasing_across_boundaries_never_decreases() -> None:
    """A concrete sweep across both boundaries is non-decreasing."""
    counts = [0.0, 3.0, 5.0, 6.0, 9.0, 10.0, 25.0]
    ranks = [_rank(_SERVICE.score_request(_base_features(c)).risk_level) for c in counts]
    assert ranks == sorted(ranks)
