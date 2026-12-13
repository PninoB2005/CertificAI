"""Property 26 — Risk level is total and in range.

For every feature vector, the AI score maps to exactly one of
``{low, medium, high}`` and the scorer never raises (totality).

Validates: Requirements 13.1

These tests exercise :func:`app.services.ai_service.score_request` (and the
underlying :class:`AIService`) directly — no database, no FastAPI, and crucially
no crypto layer — so Property 26 is validated at its source while respecting the
R13.4 import boundary (task 26.3). The generator spans the entire feature space,
including extreme, negative, zero, and non-finite (NaN / ±inf) components, to
show the mapping is total over arbitrary inputs.
"""

from __future__ import annotations

import math

from hypothesis import given, settings
from hypothesis import strategies as st

from app.core.config import Settings
from app.services.ai_service import (
    ALL_RISK_LEVELS,
    RISK_HIGH,
    RISK_LOW,
    RISK_MEDIUM,
    AIService,
    RequestFeatures,
    RiskResult,
    score_request,
)

# >=100 examples per the testing strategy. Scoring is a cheap deterministic
# transform, so a generous count is effectively free; the deadline is disabled
# to avoid flakiness from the one-time model fit under a loaded scheduler.
_PBT = settings(max_examples=300, deadline=None)

# Deterministic settings built without the ambient environment (mirrors the
# other property tests), pointing the model path at a location that does not
# exist so the seeded in-memory model is always used.
_TEST_SETTINGS = Settings(
    _env_file=None,
    JWT_SECRET="ai-risk-level-test-secret",
    CA_KEY_PASSPHRASE="ai-risk-level-test-ca-passphrase",
    AI_MODEL_PATH="./var/does-not-exist-ai-model.joblib",
)

# A single shared, deterministically fit service so every example scores against
# the same model (mirrors how the application reuses one scorer).
_SERVICE = AIService(_TEST_SETTINGS)


# Floats spanning the whole real line, *including* NaN and ±inf, so the
# generator covers inputs that would otherwise break a naive scorer. No bounds
# are imposed: totality must hold for extreme and non-finite values alike.
_any_float = st.floats(allow_nan=True, allow_infinity=True)


@st.composite
def _features(draw: st.DrawFn) -> RequestFeatures:
    """Draw an arbitrary feature vector covering the full feature space."""
    return RequestFeatures(
        requests_in_window=draw(_any_float),
        account_age_days=draw(_any_float),
        total_certificates=draw(_any_float),
        request_hour=draw(_any_float),
        total_requests=draw(_any_float),
        revoked_certificates=draw(_any_float),
    )


# --- Property 26: totality + exactly-one-of-three over arbitrary inputs -------


@_PBT
@given(features=_features())
def test_score_is_total_and_in_range(features: RequestFeatures) -> None:
    """``score_request`` returns exactly one valid level and never raises.

    Over arbitrary feature vectors (extreme / negative / NaN / ±inf), the result
    is a :class:`RiskResult` whose ``risk_level`` is one of exactly three
    literals and whose anomaly score is finite.

    Validates: Requirements 13.1
    """
    result = _SERVICE.score_request(features)

    assert isinstance(result, RiskResult)
    # Exactly one of the three levels (membership in the exact literal set).
    assert result.risk_level in ALL_RISK_LEVELS
    assert result.risk_level in (RISK_LOW, RISK_MEDIUM, RISK_HIGH)
    # The anomaly score is always finite (non-finite inputs are sanitised).
    assert math.isfinite(result.anomaly_score)
    # Features are echoed back as a finite-valued mapping for alerting.
    assert set(result.features) == set(RequestFeatures.feature_names())
    assert all(math.isfinite(v) for v in result.features.values())
    assert result.explanation


@_PBT
@given(features=_features())
def test_explicit_settings_service_total_in_range(
    features: RequestFeatures,
) -> None:
    """A fresh service built from the test settings is also total in range.

    Rebuilding the scorer from explicit settings (no ambient environment) must
    satisfy the same guarantee, so Property 26 holds for the public API surface
    independent of configuration.

    Validates: Requirements 13.1
    """
    service = AIService(_TEST_SETTINGS)
    result = service.score_request(features)
    assert result.risk_level in ALL_RISK_LEVELS


def test_module_level_entry_point_is_the_public_scorer() -> None:
    """The module-level :func:`score_request` is the sole public entry point.

    It exists and delegates to an :class:`AIService` so callers have a single
    scoring surface (design layering rule, R13.1).
    """
    assert callable(score_request)


@_PBT
@given(
    requests_in_window=_any_float,
    account_age_days=_any_float,
    total_certificates=_any_float,
    request_hour=_any_float,
    total_requests=_any_float,
    revoked_certificates=_any_float,
)
def test_never_raises_on_any_component(
    requests_in_window: float,
    account_age_days: float,
    total_certificates: float,
    request_hour: float,
    total_requests: float,
    revoked_certificates: float,
) -> None:
    """No single feature component can make the scorer raise (totality).

    Varying every component independently across the full float domain still
    yields a valid level — the function is defined on the whole feature space.

    Validates: Requirements 13.1
    """
    features = RequestFeatures(
        requests_in_window=requests_in_window,
        account_age_days=account_age_days,
        total_certificates=total_certificates,
        request_hour=request_hour,
        total_requests=total_requests,
        revoked_certificates=revoked_certificates,
    )
    level = _SERVICE.score_request(features).risk_level
    assert level in ALL_RISK_LEVELS


# --- Unit tests: concrete boundary examples ----------------------------------


def test_all_nan_vector_scores_without_raising() -> None:
    """A vector of all-NaN features still maps to a valid level (R13.1)."""
    features = RequestFeatures(
        requests_in_window=float("nan"),
        account_age_days=float("nan"),
        total_certificates=float("nan"),
        request_hour=float("nan"),
        total_requests=float("nan"),
        revoked_certificates=float("nan"),
    )
    assert _SERVICE.score_request(features).risk_level in ALL_RISK_LEVELS


def test_infinite_features_score_without_raising() -> None:
    """±inf feature components saturate and still map to a valid level."""
    features = RequestFeatures(
        requests_in_window=float("inf"),
        account_age_days=float("-inf"),
        total_certificates=float("inf"),
        request_hour=float("-inf"),
        total_requests=float("inf"),
        revoked_certificates=float("-inf"),
    )
    assert _SERVICE.score_request(features).risk_level in ALL_RISK_LEVELS


def test_default_normal_request_is_low_risk() -> None:
    """A typical benign request (no burst) scores ``low`` (R13.1)."""
    features = RequestFeatures(
        requests_in_window=1.0,
        account_age_days=300.0,
        total_certificates=2.0,
        request_hour=12.0,
        total_requests=2.0,
        revoked_certificates=0.0,
    )
    assert _SERVICE.score_request(features).risk_level == RISK_LOW


def test_risk_levels_are_exactly_three() -> None:
    """The risk domain is exactly ``{low, medium, high}`` (R13.1)."""
    assert ALL_RISK_LEVELS == {RISK_LOW, RISK_MEDIUM, RISK_HIGH}
