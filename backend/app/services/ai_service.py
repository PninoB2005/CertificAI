"""AIService — anomaly risk analysis of certificate requests (R13).

This module is the machine-learning risk engine described in design.md. It
computes quantifiable features from a certificate request plus the requesting
user's recent history, scores them with a scikit-learn ``IsolationForest``, and
maps the anomaly score to a :class:`RiskLevel` of ``"low" | "medium" | "high"``
(R13.1). A deterministic burst rule then *raises* (never lowers) the risk when
the number of requests in the configured window exceeds ``ai_burst_threshold``
(R13.3).

Architecture boundary (R13.4; design "Layering rule")
-----------------------------------------------------
The AI service exposes only one scoring entry point, :func:`score_request`, and
is **self-contained**: it imports no crypto / CA / signing / verification /
certificate module and never generates, modifies, or validates a signature or
certificate. It operates purely on plain feature inputs (:class:`RequestFeatures`,
a dataclass of numbers) and returns a plain :class:`RiskResult`. This import
boundary is enforced structurally and checked by the architecture test
(task 26.3). Keep this module free of any ``app.services.crypto_service`` /
``ca_service`` / ``signing_service`` / ``verification_service`` /
``certificate_service`` import.

Determinism
-----------
The ``IsolationForest`` is fit at construction on a seeded synthetic sample of
"normal" feature vectors (there is no training-data pipeline yet), with a fixed
``random_state``. Scoring is therefore deterministic and reproducible, which is
what the property tests (26.1 totality, 26.2 burst monotonicity) rely on. A
pre-fit model is loaded from ``ai_model_path`` when present; otherwise the fresh
seeded model is used (and optionally persisted).

Totality (Property 26)
----------------------
:func:`score_request` is *total*: for every finite feature vector — including
extreme, negative, or zero values — it returns exactly one of the three risk
levels and never raises. Non-finite inputs (NaN / ±inf) are sanitised to finite
values before scoring so the function cannot propagate a library error.
"""

from __future__ import annotations

import math
from dataclasses import dataclass, fields
from typing import Literal, Optional

import numpy as np
from sklearn.ensemble import IsolationForest

from app.core.config import Settings, get_settings

# --- Risk-level domain -------------------------------------------------------

# The three mutually exclusive risk levels (R13.1). Exposed as a type so callers
# and tests can annotate against the exact literal set.
RiskLevel = Literal["low", "medium", "high"]

RISK_LOW: RiskLevel = "low"
RISK_MEDIUM: RiskLevel = "medium"
RISK_HIGH: RiskLevel = "high"

# Ordered low -> high so the burst rule can take a monotone ``max`` over levels.
_RISK_ORDER: tuple[RiskLevel, ...] = (RISK_LOW, RISK_MEDIUM, RISK_HIGH)
_RISK_RANK: dict[RiskLevel, int] = {level: i for i, level in enumerate(_RISK_ORDER)}

ALL_RISK_LEVELS: frozenset[RiskLevel] = frozenset(_RISK_ORDER)


def _raise_level(level: RiskLevel, floor: RiskLevel) -> RiskLevel:
    """Return the higher of two risk levels (never lowers ``level``)."""
    return level if _RISK_RANK[level] >= _RISK_RANK[floor] else floor


# --- Feature vector ----------------------------------------------------------


@dataclass(frozen=True)
class RequestFeatures:
    """Quantifiable features of a certificate request (R13.1).

    Every field is a plain number derived from available system data — never a
    crypto object — so the AI layer stays decoupled from the certificate layer
    (R13.4). ``requests_in_window`` is the signal the burst rule reads (R13.3).

    The field order defines the model's input vector; keep it stable.
    """

    #: Number of requests from this user inside the configured burst window.
    requests_in_window: float = 0.0
    #: Account age in days at request time (older accounts look more normal).
    account_age_days: float = 0.0
    #: Total certificates the user already holds.
    total_certificates: float = 0.0
    #: Hour of day of the request, 0..23 (odd hours are mildly anomalous).
    request_hour: float = 12.0
    #: Count of the user's past requests regardless of window.
    total_requests: float = 0.0
    #: Count of the user's certificates currently revoked.
    revoked_certificates: float = 0.0

    def to_vector(self) -> list[float]:
        """Return the features as an ordered, finite-valued list.

        Non-finite components (NaN / ±inf) are mapped to finite stand-ins so the
        downstream model never receives a value it cannot score. This is what
        makes :func:`score_request` total over the whole feature space.
        """
        return [_finite(getattr(self, f.name)) for f in fields(self)]

    @classmethod
    def feature_names(cls) -> list[str]:
        """Ordered feature names matching :meth:`to_vector`."""
        return [f.name for f in fields(cls)]


# Large but finite clamp bound. Keeps ±inf (and absurd magnitudes) inside a
# range the model handles without overflow, without distorting ordinary inputs.
_CLAMP = 1e12


def _finite(value: object) -> float:
    """Coerce ``value`` to a finite float.

    ``NaN`` becomes ``0.0``; ``+inf`` / ``-inf`` saturate to ``±_CLAMP``; any
    value outside ``[-_CLAMP, _CLAMP]`` is clamped. Non-numeric input coerces via
    ``float`` and falls back to ``0.0`` on failure. Guaranteeing finiteness here
    is what lets the scorer be total (Property 26).
    """
    try:
        x = float(value)  # type: ignore[arg-type]
    except (TypeError, ValueError):
        return 0.0
    if math.isnan(x):
        return 0.0
    if math.isinf(x):
        return _CLAMP if x > 0 else -_CLAMP
    if x > _CLAMP:
        return _CLAMP
    if x < -_CLAMP:
        return -_CLAMP
    return x


# --- Scoring result ----------------------------------------------------------


@dataclass(frozen=True)
class RiskResult:
    """Outcome of scoring one request.

    ``risk_level`` is always one of :data:`ALL_RISK_LEVELS`. ``anomaly_score`` is
    the raw model score (higher = more normal, per scikit-learn convention);
    ``features`` and ``explanation`` are carried through for alert creation and
    the admin AI page (task 27 / R13.2, R13.5).
    """

    risk_level: RiskLevel
    anomaly_score: float
    features: dict[str, float]
    explanation: str


# --- Service -----------------------------------------------------------------

# Index of ``requests_in_window`` in the ordered feature vector (R13.1 field
# order). The model deliberately does NOT see this feature: feeding it to the
# IsolationForest made the base level non-monotone in the windowed request count
# (a higher count could score as more normal, lowering risk). Instead, the model
# scores only the non-window features and ``requests_in_window`` affects risk
# solely through the monotone burst rule, so the final level is non-decreasing
# in the windowed request count across the whole range (Property 28, R13.3).
_WINDOW_INDEX: int = RequestFeatures.feature_names().index("requests_in_window")


def _model_vector(vector: list[float]) -> list[float]:
    """Project a full feature vector onto the model's inputs.

    Drops ``requests_in_window`` (index :data:`_WINDOW_INDEX`) so the model never
    varies with it; everything else is preserved in order. Keeping this the single
    projection point means the fit sample and the scoring input stay in lockstep.
    """
    return [v for i, v in enumerate(vector) if i != _WINDOW_INDEX]


# Synthetic "normal" profile the seeded model is fit on. Each entry is a plausible
# benign request; the forest learns this region and flags points far from it. The
# ``requests_in_window`` column is excluded from the model input (see
# :data:`_WINDOW_INDEX` / :func:`_model_vector`), so it is omitted here too.
_NORMAL_PROFILE: tuple[tuple[float, ...], ...] = tuple(
    _model_vector(list(row))
    for row in (
        # requests_in_window, account_age_days, total_certs, hour, total_requests, revoked
        (0.0, 120.0, 1.0, 10.0, 1.0, 0.0),
        (1.0, 400.0, 2.0, 14.0, 2.0, 0.0),
        (0.0, 30.0, 0.0, 9.0, 1.0, 0.0),
        (1.0, 220.0, 3.0, 16.0, 3.0, 0.0),
        (0.0, 650.0, 2.0, 11.0, 2.0, 0.0),
        (1.0, 90.0, 1.0, 13.0, 2.0, 0.0),
        (0.0, 300.0, 4.0, 15.0, 4.0, 1.0),
        (1.0, 520.0, 1.0, 12.0, 1.0, 0.0),
        (0.0, 180.0, 2.0, 8.0, 2.0, 0.0),
        (1.0, 45.0, 1.0, 17.0, 1.0, 0.0),
    )
)

# Quantile cut points mapping the anomaly score to the three levels. Scores are
# sorted ascending (lowest = most anomalous), so the lowest tail is "high" risk.
_HIGH_QUANTILE = 0.15
_MEDIUM_QUANTILE = 0.40


class AIService:
    """Risk scorer for certificate requests (R13.1, R13.3, R13.4).

    Construct once and reuse; the model is fit (or loaded) at construction and
    scoring is a cheap, deterministic transform. The only public scoring entry
    point is :meth:`score_request`.
    """

    def __init__(
        self,
        settings: Optional[Settings] = None,
        *,
        random_state: int = 20240601,
    ) -> None:
        self._settings = settings or get_settings()
        self._random_state = random_state
        self._model: IsolationForest = self._build_model()
        # Precompute the score thresholds from the training sample so the
        # level mapping is stable and independent of any single request.
        self._low_threshold, self._medium_threshold = self._compute_thresholds()

    # -- model lifecycle ----------------------------------------------------

    def _build_model(self) -> IsolationForest:
        """Load a persisted model if available, else fit a seeded one.

        Loading is best-effort: any failure falls back to the deterministic
        freshly fit model so the service always comes up.
        """
        model = self._load_model()
        if model is not None:
            return model
        return self._fit_seeded_model()

    def _load_model(self) -> Optional[IsolationForest]:
        path = getattr(self._settings, "ai_model_path", None)
        if not path:
            return None
        try:
            import os

            if not os.path.exists(path):
                return None
            import joblib  # local import: optional dependency / path

            loaded = joblib.load(path)
            if not isinstance(loaded, IsolationForest):
                return None
            # The model scores the non-window feature vector. Reject a persisted
            # model whose input width does not match, so a stale 6-feature model
            # cannot reintroduce the window feature (and break Property 28).
            expected = len(_NORMAL_PROFILE[0])
            n_in = getattr(loaded, "n_features_in_", expected)
            if n_in != expected:
                return None
            return loaded
        except Exception:
            # Never let model loading break scoring; fall back to seeded fit.
            return None

    def _fit_seeded_model(self) -> IsolationForest:
        model = IsolationForest(
            n_estimators=100,
            contamination="auto",
            random_state=self._random_state,
        )
        model.fit(np.asarray(_NORMAL_PROFILE, dtype=float))
        return model

    def _compute_thresholds(self) -> tuple[float, float]:
        """Return ``(low_threshold, medium_threshold)`` score cut points.

        Scores at/above ``low_threshold`` are ``low`` risk; between the two are
        ``medium``; below ``medium_threshold`` are ``high``. Derived from the
        training sample's score distribution so the mapping is anchored to what
        the model considers normal.
        """
        scores = np.sort(
            self._model.score_samples(np.asarray(_NORMAL_PROFILE, dtype=float))
        )
        medium_threshold = float(np.quantile(scores, _HIGH_QUANTILE))
        low_threshold = float(np.quantile(scores, _MEDIUM_QUANTILE))
        # Guard against a degenerate equal-threshold case.
        if low_threshold <= medium_threshold:
            low_threshold = medium_threshold
        return low_threshold, medium_threshold

    # -- scoring ------------------------------------------------------------

    def _level_from_score(self, score: float) -> RiskLevel:
        """Map a (finite) anomaly score to a risk level.

        Higher scores are more normal (scikit-learn convention): the most
        anomalous tail is ``high``, the middle band ``medium``, the rest ``low``.
        """
        if score < self._medium_threshold:
            return RISK_HIGH
        if score < self._low_threshold:
            return RISK_MEDIUM
        return RISK_LOW

    def score_request(self, features: RequestFeatures) -> RiskResult:
        """Score one request and return its :class:`RiskResult` (R13.1, R13.3).

        This is the **only** public scoring entry point (design layering rule).
        It is total: for every :class:`RequestFeatures` it returns exactly one
        risk level in :data:`ALL_RISK_LEVELS` and never raises. The model score
        sets a base level; the burst rule then raises (never lowers) it when the
        windowed request count exceeds the configured threshold (R13.3).
        """
        vector = features.to_vector()
        score = self._safe_score(vector)
        base_level = self._level_from_score(score)

        level = base_level
        threshold = int(getattr(self._settings, "ai_burst_threshold", 5))
        requests_in_window = _finite(features.requests_in_window)
        burst = requests_in_window > threshold
        if burst:
            # Many requests in the window raise risk monotonically. A large
            # burst (well over the threshold) is treated as high.
            if requests_in_window >= 2 * threshold:
                level = _raise_level(level, RISK_HIGH)
            else:
                level = _raise_level(level, RISK_MEDIUM)

        explanation = self._explain(features, base_level, level, burst, threshold)
        return RiskResult(
            risk_level=level,
            anomaly_score=score,
            features=dict(zip(RequestFeatures.feature_names(), vector)),
            explanation=explanation,
        )

    def _safe_score(self, vector: list[float]) -> float:
        """Return the model's anomaly score for ``vector``, never raising.

        ``vector`` is already finite (via :meth:`RequestFeatures.to_vector`); any
        unexpected model error still degrades to the most-anomalous score so the
        caller gets a usable (high-risk-leaning) result instead of an exception.

        The model input excludes ``requests_in_window`` (see :func:`_model_vector`)
        so the base anomaly score never varies with the windowed request count;
        that feature influences risk only via the monotone burst rule (R13.3).
        """
        try:
            arr = np.asarray([_model_vector(vector)], dtype=float)
            raw = float(self._model.score_samples(arr)[0])
            return _finite(raw)
        except Exception:
            return -_CLAMP

    def _explain(
        self,
        features: RequestFeatures,
        base_level: RiskLevel,
        final_level: RiskLevel,
        burst: bool,
        threshold: int,
    ) -> str:
        """Build a short human-readable explanation for alerts (R13.2)."""
        parts = [
            f"Model risk {base_level} from anomaly score over features "
            f"(requests_in_window={_finite(features.requests_in_window):g}, "
            f"account_age_days={_finite(features.account_age_days):g}, "
            f"total_certificates={_finite(features.total_certificates):g})."
        ]
        if burst:
            parts.append(
                f"Burst rule raised risk to {final_level}: "
                f"{_finite(features.requests_in_window):g} requests in the window "
                f"exceed the threshold of {threshold}."
            )
        return " ".join(parts)


# Module-level convenience: a lazily constructed shared scorer so callers (and
# the property tests) can score without managing model lifecycle. The instance
# is built on first use and reused for determinism.
_default_service: Optional[AIService] = None


def get_ai_service() -> AIService:
    """Return a process-wide shared :class:`AIService` (lazily constructed)."""
    global _default_service
    if _default_service is None:
        _default_service = AIService()
    return _default_service


def score_request(features: RequestFeatures) -> RiskResult:
    """Score ``features`` with the shared service — the public entry point."""
    return get_ai_service().score_request(features)
