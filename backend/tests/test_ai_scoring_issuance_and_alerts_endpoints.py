"""Integration test: AI scoring runs before issuance and admin sees alerts (task 27.2).

Exercises the issuance + AI-alert wiring end to end against an in-memory SQLite
database, a deterministic JWT secret, and a throwaway on-disk CA key store — the
same harness as ``tests/test_certificate_lifecycle_endpoints.py`` and
``tests/test_sign_verify_endpoints.py`` — covering the two acceptance criteria
this task names:

* **AI scoring runs BEFORE issuance completes (R6.6).** After a successful
  ``POST /api/certificates/request`` the ``certificate_requests`` row carries a
  populated ``risk_level`` (one of ``low`` / ``medium`` / ``high``), proving the
  real scorer ran *during* issuance. On an elevated-risk request (engineered via
  a seeded burst of prior requests inside the configured window) an ``ai_alerts``
  row and an ``ai_alert_generated`` audit entry are created and committed
  atomically with the certificate — which is still issued — so the alert and the
  issued certificate share one transaction. A clean low-risk first request
  creates no alert and no alert-audit entry.
* **Admin sees alerts (R13.5).** ``GET /api/ai/alerts`` as an administrator
  returns the created alert(s) with risk level, explanation, and scored
  features; a non-admin is denied with 403 and an unauthenticated caller with
  401.

Elevated risk is engineered deterministically without depending on wall-clock
timing: the test pins a low ``ai_burst_threshold`` (2) in the per-test
:class:`Settings` and seeds the acting user's ``certificate_requests`` history
with four rows inside the burst window. The extractor counts those four plus the
request being made now, so ``requests_in_window == 5`` — at or above
``2 * threshold`` — which the burst rule raises to ``high`` regardless of the
model's base level. The account-age floor and neutral request hour in the
extractor keep a *fresh* user's first request scoring ``low`` on the clean path.

The shared :class:`~app.services.ai_service.AIService` cached inside
``certificate_service`` is reset before each client is built so the scorer is
(re)constructed from these per-test settings — honouring the injected burst
threshold rather than a scorer left over from another test or ambient config.
"""

from __future__ import annotations

import json
import sqlite3
from datetime import datetime, timedelta, timezone

import pytest
from fastapi.testclient import TestClient
from sqlalchemy import create_engine, event
from sqlalchemy.orm import Session, sessionmaker
from sqlalchemy.pool import StaticPool

from app.core import config
from app.core.config import Settings, get_settings
from app.core.database import get_db
from app.main import create_app
from app.models import Base, Certificate, Role, User
from app.models.ai_alert import AIAlert
from app.models.audit_log import AuditLog
from app.models.certificate_request import CertificateRequest
from app.services import audit_service, certificate_service

# A strong password satisfying the account + key-protection policy (R6.5).
_GOOD_PASSWORD = "Str0ng-Passw0rd!"
_KEY_PASSWORD = "K3y-Pr0tect-Pass!"

_TEST_JWT_SECRET = "ai-scoring-issuance-test-secret"
_TEST_CA_PASSPHRASE = "ai-scoring-issuance-test-ca-passphrase"

# A low burst threshold so a small, deterministic seeded history trips the rule.
_BURST_THRESHOLD = 2


@pytest.fixture()
def test_settings(tmp_path) -> Settings:
    """Deterministic settings with an isolated CA key store and low burst cutoff.

    ``ca_key_path`` lives under pytest's ``tmp_path`` so the CA bootstrap writes
    its encrypted key into a throwaway location. ``ai_burst_threshold`` is pinned
    low (2) and ``ai_model_path`` points at a non-existent file so the scorer
    always uses its deterministic seeded model, keeping risk a pure function of
    the engineered feature vector.
    """
    return Settings(
        _env_file=None,
        JWT_SECRET=_TEST_JWT_SECRET,
        CA_KEY_PASSPHRASE=_TEST_CA_PASSPHRASE,
        CA_KEY_PATH=str(tmp_path / "ca_key.pem"),
        AI_BURST_THRESHOLD=_BURST_THRESHOLD,
        AI_BURST_WINDOW_MINUTES=10,
        AI_MODEL_PATH=str(tmp_path / "does-not-exist-ai-model.joblib"),
    )


@pytest.fixture(autouse=True)
def _pin_settings(monkeypatch: pytest.MonkeyPatch, test_settings: Settings):
    """Pin every ``get_settings()`` call to the per-test settings.

    ``get_current_user`` -> ``verify_token`` and the CA service both read the
    module-level ``get_settings()`` directly; pinning it ensures the login token
    and the protected routes share one JWT secret and that the CA always reads
    the isolated key path and passphrase.
    """
    monkeypatch.setattr(config, "get_settings", lambda: test_settings)
    import app.services.auth_service as auth_mod

    monkeypatch.setattr(auth_mod, "get_settings", lambda: test_settings)
    yield


@pytest.fixture(autouse=True)
def _reset_shared_scorer():
    """Reset the issuance-side shared AIService around each test.

    ``certificate_service`` lazily builds and caches one :class:`AIService` from
    the first issuance's settings. Clearing it before and after each test makes
    the scorer rebuild from *this* test's settings (its low burst threshold),
    rather than inheriting one fitted under a different configuration from an
    earlier test in the same process.
    """
    certificate_service._ai_service = None
    yield
    certificate_service._ai_service = None


def _make_sessionmaker() -> sessionmaker[Session]:
    engine = create_engine(
        "sqlite://",
        connect_args={"check_same_thread": False},
        poolclass=StaticPool,
    )

    @event.listens_for(engine, "connect")
    def _enable_sqlite_fks(dbapi_connection, _record):  # noqa: ANN001
        if isinstance(dbapi_connection, sqlite3.Connection):
            cursor = dbapi_connection.cursor()
            cursor.execute("PRAGMA foreign_keys=ON")
            cursor.close()

    Base.metadata.create_all(engine)
    sm = sessionmaker(bind=engine, autoflush=False, expire_on_commit=False)
    with sm() as db:
        for name in ("user", "admin"):
            if db.query(Role).filter(Role.name == name).one_or_none() is None:
                db.add(Role(name=name))
        db.commit()
    return sm


@pytest.fixture()
def session_factory() -> sessionmaker[Session]:
    return _make_sessionmaker()


@pytest.fixture()
def client(
    session_factory: sessionmaker[Session], test_settings: Settings
) -> TestClient:
    app = create_app()

    def _override_get_db():
        db = session_factory()
        try:
            yield db
        finally:
            db.close()

    app.dependency_overrides[get_db] = _override_get_db
    app.dependency_overrides[get_settings] = lambda: test_settings
    return TestClient(app)


# --- Helpers -----------------------------------------------------------------


def _register(client: TestClient, *, email: str, name: str) -> None:
    resp = client.post(
        "/api/auth/register",
        json={"email": email, "name": name, "password": _GOOD_PASSWORD},
    )
    assert resp.status_code == 201, resp.text


def _bearer(client: TestClient, email: str) -> dict[str, str]:
    resp = client.post(
        "/api/auth/login", json={"email": email, "password": _GOOD_PASSWORD}
    )
    assert resp.status_code == 200, resp.text
    return {"Authorization": f"Bearer {resp.json()['access_token']}"}


def _promote_to_admin(session_factory: sessionmaker[Session], email: str) -> None:
    with session_factory() as db:
        admin_role = db.query(Role).filter(Role.name == "admin").one()
        user = db.query(User).filter(User.email == email.lower()).one()
        user.role_id = admin_role.id
        db.add(user)
        db.commit()


def _request_certificate(client: TestClient, headers: dict[str, str]):
    return client.post(
        "/api/certificates/request",
        headers=headers,
        json={"key_password": _KEY_PASSWORD, "key_algorithm": "rsa"},
    )


def _user_id(session_factory: sessionmaker[Session], email: str) -> int:
    with session_factory() as db:
        return db.query(User).filter(User.email == email.lower()).one().id


def _seed_burst_history(
    session_factory: sessionmaker[Session], user_id: int, *, count: int
) -> None:
    """Seed ``count`` recent ``certificate_requests`` rows inside the window.

    The extractor counts the user's requests created within the last 24h window
    (``_BURST_WINDOW_HOURS``), including the one being made now. Seeding ``count``
    rows a few minutes ago therefore drives ``requests_in_window`` to
    ``count + 1`` on the next real request. With ``count`` chosen so that total
    is ``>= 2 * threshold``, the burst rule raises the risk to ``high``.
    """
    recent = datetime.now(timezone.utc) - timedelta(minutes=5)
    with session_factory() as db:
        for _ in range(count):
            db.add(
                CertificateRequest(
                    user_id=user_id, status="issued", created_at=recent
                )
            )
        db.commit()


def _alert_audit_count(session_factory: sessionmaker[Session]) -> int:
    with session_factory() as db:
        return (
            db.query(AuditLog)
            .filter(AuditLog.event_type == audit_service.EVENT_AI_ALERT_GENERATED)
            .count()
        )


def test_burst_window_uses_configured_minutes(
    session_factory: sessionmaker[Session],
    test_settings: Settings,
) -> None:
    """Only requests inside the configured 10-minute window are counted."""
    now = datetime.now(timezone.utc)

    with session_factory() as db:
        user = User(
            email="window@example.test",
            name="Window Test",
            password_hash="unused",
            role_id=db.query(Role).filter(Role.name == "user").one().id,
        )
        db.add(user)
        db.flush()

        db.add_all([
            CertificateRequest(
                user_id=user.id,
                status="issued",
                created_at=now - timedelta(minutes=5),
            ),
            CertificateRequest(
                user_id=user.id,
                status="issued",
                created_at=now - timedelta(minutes=15),
            ),
        ])
        db.flush()

        features = certificate_service._extract_request_features(
            db, user, now=now, settings=test_settings
        )

        assert features.requests_in_window == 1



# --- R6.6: scoring runs before issuance completes ----------------------------


def test_low_risk_first_request_scores_during_issuance_without_alert(
    client: TestClient, session_factory: sessionmaker[Session]
) -> None:
    """A clean first request is scored during issuance and raises no alert (R6.6).

    The successful response reports ``risk_level == "low"``, the persisted
    ``certificate_requests`` row carries that same populated level (proving the
    scorer ran *during* issuance, not afterwards), and no ``ai_alerts`` row or
    ``ai_alert_generated`` audit entry exists on this clean path.
    """
    _register(client, email="clean@example.test", name="Clean")
    headers = _bearer(client, "clean@example.test")

    resp = _request_certificate(client, headers)
    assert resp.status_code == 201, resp.text
    body = resp.json()
    assert body["risk_level"] == "low"
    assert body["certificate"]["status"] == "valid"

    with session_factory() as db:
        # Exactly one request row, and it carries the scored low risk level.
        rows = db.query(CertificateRequest).all()
        assert len(rows) == 1
        assert rows[0].risk_level == "low"
        assert rows[0].status == "issued"
        # No alert was raised for a low-risk request.
        assert db.query(AIAlert).count() == 0
    # ...and no alert-generated audit entry either (clean path).
    assert _alert_audit_count(session_factory) == 0


def test_elevated_risk_request_creates_alert_atomically_and_still_issues(
    client: TestClient, session_factory: sessionmaker[Session]
) -> None:
    """A burst request scores elevated, raises an alert, and still issues (R6.6).

    A seeded burst of prior requests inside the window drives
    ``requests_in_window`` at/above ``2 * threshold`` so the request scores
    ``high``. The response still returns a 201 with an issued certificate; the
    ``certificate_requests`` row records the elevated level; and an ``ai_alerts``
    row plus an ``ai_alert_generated`` audit entry were committed together with
    the certificate (scoring + alerting happened before/at issuance, R6.6).
    """
    _register(client, email="burst@example.test", name="Burst")
    headers = _bearer(client, "burst@example.test")
    uid = _user_id(session_factory, "burst@example.test")

    # Seed enough history that current + seeded >= 2 * threshold -> high.
    _seed_burst_history(session_factory, uid, count=2 * _BURST_THRESHOLD)

    resp = _request_certificate(client, headers)
    assert resp.status_code == 201, resp.text
    body = resp.json()
    # The certificate is still issued despite the elevated risk.
    assert body["certificate"]["status"] == "valid"
    assert body["certificate"]["serial_number"]
    assert body["risk_level"] in ("medium", "high")
    elevated_level = body["risk_level"]

    with session_factory() as db:
        # The certificate was persisted (issuance committed).
        assert db.query(Certificate).count() == 1

        # The newest request row (the real one) carries the elevated level.
        newest = (
            db.query(CertificateRequest)
            .order_by(CertificateRequest.id.desc())
            .first()
        )
        assert newest is not None
        assert newest.status == "issued"
        assert newest.risk_level == elevated_level
        assert newest.risk_level in ("medium", "high")

        # Exactly one alert exists, tied to that request, with the same level,
        # a non-empty explanation, and the scored features recoverable as JSON.
        alerts = db.query(AIAlert).all()
        assert len(alerts) == 1
        alert = alerts[0]
        assert alert.request_id == newest.id
        assert alert.risk_level == elevated_level
        assert alert.explanation.strip()
        features = json.loads(alert.features_json)
        assert isinstance(features, dict)
        # The burst signal that drove the elevated risk is recorded.
        assert features["requests_in_window"] >= 2 * _BURST_THRESHOLD

    # Exactly one ai_alert_generated audit entry accompanies the alert (R13.2),
    # committed in the same transaction as the certificate (R6.6).
    assert _alert_audit_count(session_factory) == 1


# --- R13.5: admin sees alerts; non-admin is denied ---------------------------


def test_admin_sees_alerts_with_level_explanation_and_features(
    client: TestClient, session_factory: sessionmaker[Session]
) -> None:
    """An admin retrieves the raised alert with its level, text, and features (R13.5)."""
    _register(client, email="risky@example.test", name="Risky")
    _register(client, email="admin@example.test", name="Admin")
    risky_headers = _bearer(client, "risky@example.test")
    uid = _user_id(session_factory, "risky@example.test")

    _seed_burst_history(session_factory, uid, count=2 * _BURST_THRESHOLD)
    issue = _request_certificate(client, risky_headers)
    assert issue.status_code == 201, issue.text
    elevated_level = issue.json()["risk_level"]
    assert elevated_level in ("medium", "high")

    _promote_to_admin(session_factory, "admin@example.test")
    admin_headers = _bearer(client, "admin@example.test")

    resp = client.get("/api/ai/alerts", headers=admin_headers)
    assert resp.status_code == 200, resp.text
    alerts = resp.json()["alerts"]
    assert len(alerts) == 1
    alert = alerts[0]
    assert alert["risk_level"] == elevated_level
    assert alert["explanation"].strip()
    assert isinstance(alert["features"], dict)
    assert alert["features"]["requests_in_window"] >= 2 * _BURST_THRESHOLD
    assert "request_id" in alert and "created_at" in alert


def test_alerts_endpoint_denies_non_admin_and_unauthenticated(
    client: TestClient, session_factory: sessionmaker[Session]
) -> None:
    """A non-admin gets 403 and an unauthenticated caller 401 on /ai/alerts (R13.5)."""
    _register(client, email="plainuser@example.test", name="Plain User")
    user_headers = _bearer(client, "plainuser@example.test")

    # Authenticated but non-admin -> 403.
    denied = client.get("/api/ai/alerts", headers=user_headers)
    assert denied.status_code == 403, denied.text

    # Unauthenticated -> 401.
    unauth = client.get("/api/ai/alerts")
    assert unauth.status_code == 401, unauth.text


def test_admin_sees_no_alerts_when_only_clean_requests_exist(
    client: TestClient, session_factory: sessionmaker[Session]
) -> None:
    """With only low-risk issuance, the admin alerts listing is empty (R13.5)."""
    _register(client, email="calmuser@example.test", name="Calm User")
    _register(client, email="admin2@example.test", name="Admin Two")
    calm_headers = _bearer(client, "calmuser@example.test")

    assert _request_certificate(client, calm_headers).status_code == 201

    _promote_to_admin(session_factory, "admin2@example.test")
    admin_headers = _bearer(client, "admin2@example.test")

    resp = client.get("/api/ai/alerts", headers=admin_headers)
    assert resp.status_code == 200, resp.text
    assert resp.json()["alerts"] == []
