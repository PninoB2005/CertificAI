"""Property 27 — Alert creation on elevated risk.

For every request whose computed risk is ``medium`` or ``high``, an AI alert
carrying that risk level, the scored features, and a non-empty explanation is
created (together with an ``ai_alert_generated`` audit entry); for ``low`` risk,
nothing is created — no alert row and no audit entry.

Validates: Requirements 13.2

Test strategy
-------------
The property is a pure consequence of the risk level, so these tests drive
:func:`app.services.alert_service.maybe_create_alert` directly with
Hypothesis-constructed :class:`~app.services.ai_service.RiskResult` values across
all three levels, with generated feature mappings and explanations. This is the
deterministic surface the design calls out (no model fit, no key generation):
the alert-creation decision depends only on the risk level it is handed.

Each example runs against a fresh in-memory SQLite database (``StaticPool`` so
the single connection is shared across the session) seeded with one user and one
``certificate_requests`` row, so the ``ai_alerts`` foreign key is satisfiable and
the created alert can be read back and asserted field-by-field.

The suite also includes a smoke test that exercises the *real* path end to end:
engineered feature vectors are scored through the real ``AIService`` and fed to
``maybe_create_alert``, confirming the elevated-risk result actually persists an
alert while a low result does not — tying the property back to the live scorer.
"""

from __future__ import annotations

from hypothesis import given, settings
from hypothesis import strategies as st
from sqlalchemy import create_engine
from sqlalchemy.orm import Session, sessionmaker
from sqlalchemy.pool import StaticPool

from app.models import Base
from app.models.ai_alert import AIAlert
from app.models.audit_log import AuditLog
from app.models.certificate_request import CertificateRequest
from app.models.role import Role
from app.models.user import User
from app.services import alert_service, audit_service
from app.services.ai_service import (
    RISK_HIGH,
    RISK_LOW,
    RISK_MEDIUM,
    AIService,
    RequestFeatures,
    RiskResult,
)
from app.services.alert_service import maybe_create_alert

# >=100 examples per the testing strategy. Each example is a cheap DB round trip
# against in-memory SQLite, so a generous count stays fast; the deadline is
# disabled to avoid flakiness from the per-example schema build under load.
_PBT = settings(max_examples=200, deadline=None)

_ELEVATED_LEVELS = (RISK_MEDIUM, RISK_HIGH)
_ALL_LEVELS = (RISK_LOW, RISK_MEDIUM, RISK_HIGH)


def _make_session() -> Session:
    """Create a fresh in-memory SQLite session with the full schema."""
    engine = create_engine(
        "sqlite://",
        connect_args={"check_same_thread": False},
        poolclass=StaticPool,
    )
    Base.metadata.create_all(engine)
    return sessionmaker(bind=engine, autoflush=False, expire_on_commit=False)()


def _seed_user_and_request(db: Session) -> tuple[User, CertificateRequest]:
    """Seed a role, a user, and a pending ``certificate_requests`` row."""
    role = Role(name="user")
    db.add(role)
    db.flush()
    user = User(
        email="holder@example.example",
        name="Holder",
        password_hash="x",
        role_id=role.id,
    )
    db.add(user)
    db.flush()
    request = CertificateRequest(user_id=user.id, status="pending")
    db.add(request)
    db.commit()
    db.refresh(user)
    db.refresh(request)
    return user, request


# --- Generators --------------------------------------------------------------

# A plain feature mapping with finite values, matching what the scorer echoes.
_feature_values = st.floats(
    allow_nan=False, allow_infinity=False, min_value=-1e9, max_value=1e9
)
_features_map = st.dictionaries(
    keys=st.sampled_from(RequestFeatures.feature_names()),
    values=_feature_values,
    min_size=0,
    max_size=len(RequestFeatures.feature_names()),
)
# Non-empty explanations (the scorer always produces one).
_explanations = st.text(min_size=1, max_size=200).filter(lambda s: s.strip())
_scores = st.floats(allow_nan=False, allow_infinity=False, min_value=-10.0, max_value=10.0)


def _risk_result(level: str) -> st.SearchStrategy[RiskResult]:
    """Strategy for a :class:`RiskResult` carrying the given risk ``level``."""
    return st.builds(
        RiskResult,
        risk_level=st.just(level),
        anomaly_score=_scores,
        features=_features_map,
        explanation=_explanations,
    )


def _count_alerts(db: Session, request_id: int) -> int:
    return (
        db.query(AIAlert).filter(AIAlert.request_id == request_id).count()
    )


def _count_alert_audits(db: Session) -> int:
    return (
        db.query(AuditLog)
        .filter(AuditLog.event_type == audit_service.EVENT_AI_ALERT_GENERATED)
        .count()
    )


# --- Property 27: elevated risk creates exactly one alert --------------------


@_PBT
@given(data=st.data(), level=st.sampled_from(_ELEVATED_LEVELS))
def test_elevated_risk_creates_exactly_one_alert(data: st.DataObject, level: str) -> None:
    """A medium/high risk creates one alert with that level + features + text.

    The created ``ai_alerts`` row carries the exact risk level, the scored
    features (recoverable from ``features_json``), and the non-empty explanation,
    and exactly one ``ai_alert_generated`` audit entry is written.

    Validates: Requirements 13.2
    """
    import json

    risk_result = data.draw(_risk_result(level))
    db = _make_session()
    try:
        _user, request = _seed_user_and_request(db)

        alert = maybe_create_alert(db, request.id, risk_result, user_id=_user.id)

        assert alert is not None
        assert _count_alerts(db, request.id) == 1
        assert alert.risk_level == level
        assert alert.risk_level in _ELEVATED_LEVELS
        # Features round-trip through the stored JSON.
        assert json.loads(alert.features_json) == risk_result.features
        # Explanation carried through and non-empty.
        assert alert.explanation == risk_result.explanation
        assert alert.explanation.strip()
        # Exactly one audit entry of the right type.
        assert _count_alert_audits(db) == 1
    finally:
        db.close()


@_PBT
@given(risk_result=_risk_result(RISK_LOW))
def test_low_risk_creates_no_alert_and_no_audit(risk_result: RiskResult) -> None:
    """A low risk creates no alert row and no audit entry, and returns ``None``.

    Validates: Requirements 13.2
    """
    db = _make_session()
    try:
        _user, request = _seed_user_and_request(db)

        result = maybe_create_alert(db, request.id, risk_result, user_id=_user.id)

        assert result is None
        assert _count_alerts(db, request.id) == 0
        assert _count_alert_audits(db) == 0
    finally:
        db.close()


@_PBT
@given(data=st.data(), level=st.sampled_from(_ALL_LEVELS))
def test_alert_created_iff_elevated(data: st.DataObject, level: str) -> None:
    """Across all three levels: an alert exists exactly when risk is elevated.

    This is the full biconditional of Property 27 in one generator — the number
    of alert rows is 1 for medium/high and 0 for low, and the audit count tracks
    it exactly.

    Validates: Requirements 13.2
    """
    risk_result = data.draw(_risk_result(level))
    db = _make_session()
    try:
        _user, request = _seed_user_and_request(db)

        alert = maybe_create_alert(db, request.id, risk_result, user_id=_user.id)

        expected = 1 if level in _ELEVATED_LEVELS else 0
        assert _count_alerts(db, request.id) == expected
        assert _count_alert_audits(db) == expected
        assert (alert is not None) == (level in _ELEVATED_LEVELS)
        if alert is not None:
            assert alert.risk_level == level
    finally:
        db.close()


# --- Unit tests: boundary examples -------------------------------------------


def test_medium_and_high_each_create_an_alert() -> None:
    """Concrete medium and high results both persist an alert (R13.2)."""
    for level in (RISK_MEDIUM, RISK_HIGH):
        db = _make_session()
        try:
            _user, request = _seed_user_and_request(db)
            rr = RiskResult(
                risk_level=level,
                anomaly_score=-0.2,
                features={"requests_in_window": 9.0, "account_age_days": 1.0},
                explanation=f"{level} risk because of a burst",
            )
            alert = maybe_create_alert(db, request.id, rr)
            assert alert is not None
            assert alert.risk_level == level
            assert _count_alerts(db, request.id) == 1
        finally:
            db.close()


def test_real_scorer_elevated_features_create_alert() -> None:
    """End to end: a burst-engineered vector scores elevated and raises an alert.

    Drives the *real* ``AIService`` with a feature vector engineered to trip the
    burst rule, then feeds the resulting ``RiskResult`` to ``maybe_create_alert``
    and confirms an alert carrying the scored risk level is persisted — tying
    Property 27 to the live scorer rather than only constructed results.
    """
    from app.core.config import Settings

    svc = AIService(
        Settings(
            _env_file=None,
            JWT_SECRET="prop27-test-secret",
            CA_KEY_PASSPHRASE="prop27-test-ca-passphrase",
            AI_MODEL_PATH="./var/does-not-exist-ai-model.joblib",
            AI_BURST_THRESHOLD=5,
        )
    )
    # Far over the burst threshold -> high (burst raises to high at >= 2x).
    bursty = RequestFeatures(
        requests_in_window=50.0,
        account_age_days=1.0,
        total_certificates=20.0,
        request_hour=3.0,
        total_requests=50.0,
        revoked_certificates=5.0,
    )
    result = svc.score_request(bursty)
    assert result.risk_level in (RISK_MEDIUM, RISK_HIGH)

    db = _make_session()
    try:
        _user, request = _seed_user_and_request(db)
        alert = maybe_create_alert(db, request.id, result)
        assert alert is not None
        assert alert.risk_level == result.risk_level
        assert _count_alerts(db, request.id) == 1
    finally:
        db.close()


def test_real_scorer_benign_features_create_no_alert() -> None:
    """End to end: a benign vector scores low and raises no alert (R13.2)."""
    from app.core.config import Settings

    svc = AIService(
        Settings(
            _env_file=None,
            JWT_SECRET="prop27-test-secret",
            CA_KEY_PASSPHRASE="prop27-test-ca-passphrase",
            AI_MODEL_PATH="./var/does-not-exist-ai-model.joblib",
        )
    )
    benign = RequestFeatures(
        requests_in_window=1.0,
        account_age_days=300.0,
        total_certificates=2.0,
        request_hour=12.0,
        total_requests=2.0,
        revoked_certificates=0.0,
    )
    result = svc.score_request(benign)
    assert result.risk_level == RISK_LOW

    db = _make_session()
    try:
        _user, request = _seed_user_and_request(db)
        alert = maybe_create_alert(db, request.id, result)
        assert alert is None
        assert _count_alerts(db, request.id) == 0
    finally:
        db.close()
