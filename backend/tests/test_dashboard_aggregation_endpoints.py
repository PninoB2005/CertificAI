"""Integration tests for the dashboard aggregation endpoints (task 29.1).

Exercises ``GET /api/dashboard/admin`` and ``GET /api/dashboard/me`` end to end
against an in-memory SQLite database (``StaticPool`` so every session sees the
same rows) with the database dependency overridden and a fixed-secret
:class:`Settings`, following ``tests/test_certificate_lifecycle_endpoints.py``.

Coverage:

* **Admin counts match seeded data (R14.1).** The database is seeded with a
  known population — users, certificates in each status (valid / expired /
  revoked, including a certificate that is *both* expired and revoked to pin the
  ``revoked > expired > valid`` precedence), digital signatures, verification
  records, and AI alerts — and the returned counts are asserted to equal the
  seeded figures exactly. The chart series and recent-activity feed are checked
  for shape and content.
* **Non-admin is forbidden (R3.2).** A normal user calling
  ``/api/dashboard/admin`` receives 403; an unauthenticated caller 401.
* **User feed is ownership-scoped (R15.1, R15.2).** Two users (A and B) are each
  seeded with their own certificates, signatures, verifications, and audit
  events. ``GET /api/dashboard/me`` as user A returns only A's data and none of
  B's — across certificates, signed documents, latest verifications, and the
  activity feed.

Rows are seeded directly through the ORM (rather than driving the full issuance
HTTP flow) so each dashboard quantity is controlled exactly and the assertions
can compare against precise expected numbers.
"""

from __future__ import annotations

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
from app.models import (
    AIAlert,
    AuditLog,
    Base,
    Certificate,
    CertificateAuthority,
    CertificateRequest,
    DigitalSignature,
    RevokedCertificate,
    Role,
    User,
    VerificationRecord,
)

_GOOD_PASSWORD = "Str0ng-Passw0rd!"
_TEST_JWT_SECRET = "dashboard-aggregation-test-secret"
_TEST_CA_PASSPHRASE = "dashboard-aggregation-test-ca-passphrase"

# Anchor the seeded timestamps to the real current instant. The dashboard
# service computes certificate status against ``datetime.now(timezone.utc)``
# (it exposes a ``now`` override but the endpoint does not pass one), so seeding
# relative to the live clock keeps the "valid" fixtures genuinely in-window and
# the "expired" fixtures genuinely past expiry regardless of the calendar date.
_NOW = datetime.now(timezone.utc)


@pytest.fixture()
def test_settings(tmp_path) -> Settings:
    return Settings(
        _env_file=None,
        JWT_SECRET=_TEST_JWT_SECRET,
        CA_KEY_PASSPHRASE=_TEST_CA_PASSPHRASE,
        CA_KEY_PATH=str(tmp_path / "ca_key.pem"),
    )


@pytest.fixture(autouse=True)
def _pin_settings(monkeypatch: pytest.MonkeyPatch, test_settings: Settings):
    monkeypatch.setattr(config, "get_settings", lambda: test_settings)
    import app.services.auth_service as auth_mod

    monkeypatch.setattr(auth_mod, "get_settings", lambda: test_settings)
    yield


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


# --- Seeding helpers ---------------------------------------------------------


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


def _ensure_ca(db: Session) -> CertificateAuthority:
    """Return a CA row to satisfy the ``certificates.ca_id`` foreign key."""
    ca = db.query(CertificateAuthority).first()
    if ca is None:
        ca = CertificateAuthority(
            name="Test Root CA",
            root_cert_pem="-----BEGIN CERTIFICATE-----\nTEST\n-----END CERTIFICATE-----",
            encrypted_key_ref="test-ca-key",
        )
        db.add(ca)
        db.flush()
    return ca


_serial_counter = {"n": 0}


def _next_serial() -> str:
    _serial_counter["n"] += 1
    return format(0x1000 + _serial_counter["n"], "x")


def _make_cert(
    db: Session,
    *,
    user: User,
    ca: CertificateAuthority,
    issued_at: datetime,
    expires_at: datetime,
) -> Certificate:
    serial = _next_serial()
    cert = Certificate(
        user_id=user.id,
        ca_id=ca.id,
        serial_number=serial,
        subject=f"CN={user.name}",
        issuer="CN=Test Root CA",
        public_key_pem="-----BEGIN PUBLIC KEY-----\nTEST\n-----END PUBLIC KEY-----",
        cert_pem="-----BEGIN CERTIFICATE-----\nTEST\n-----END CERTIFICATE-----",
        signature_algorithm="RSA-PSS-SHA256",
        issued_at=issued_at,
        expires_at=expires_at,
    )
    db.add(cert)
    db.flush()
    return cert


def _revoke(db: Session, cert: Certificate, *, when: datetime) -> None:
    db.add(
        RevokedCertificate(
            certificate_id=cert.id,
            serial_number=cert.serial_number,
            revoked_at=when,
            reason="test",
        )
    )
    db.flush()


def _sign(db: Session, *, user: User, cert: Certificate, when: datetime) -> None:
    db.add(
        DigitalSignature(
            user_id=user.id,
            certificate_id=cert.id,
            document_sha256="a" * 64,
            algorithm="RSA-PSS-SHA256",
            signed_at=when,
        )
    )
    db.flush()


def _verify(
    db: Session, *, user: User, serial: str, label: str, when: datetime
) -> None:
    db.add(
        VerificationRecord(
            user_id=user.id,
            certificate_serial=serial,
            document_sha256="b" * 64,
            result_label=label,
            checks_json="{}",
            created_at=when,
        )
    )
    db.flush()


def _alert(db: Session, *, user: User, when: datetime) -> None:
    req = CertificateRequest(user_id=user.id, status="pending")
    db.add(req)
    db.flush()
    db.add(
        AIAlert(
            request_id=req.id,
            risk_level="high",
            features_json="{}",
            explanation="seeded alert",
            created_at=when,
        )
    )
    db.flush()


def _audit(
    db: Session, *, user_id: int | None, event_type: str, when: datetime
) -> None:
    db.add(
        AuditLog(
            user_id=user_id,
            event_type=event_type,
            description=f"{event_type} seeded",
            result="success",
            created_at=when,
        )
    )
    db.flush()


# --- Admin counts match seeded data (R14.1) ----------------------------------


def test_admin_dashboard_counts_match_seeded_data(
    client: TestClient, session_factory: sessionmaker[Session]
) -> None:
    """Admin counts equal the exactly-seeded population, with status precedence."""
    _register(client, email="admin@example.test", name="Admin")
    _register(client, email="alice@example.test", name="Alice")
    _register(client, email="bob@example.test", name="Bob")
    _promote_to_admin(session_factory, "admin@example.test")

    past = _NOW - timedelta(days=400)
    future = _NOW + timedelta(days=365)

    with session_factory() as db:
        ca = _ensure_ca(db)
        alice = db.query(User).filter(User.email == "alice@example.test").one()
        bob = db.query(User).filter(User.email == "bob@example.test").one()

        # 2 valid certificates (not expired, not revoked).
        v1 = _make_cert(db, user=alice, ca=ca, issued_at=_NOW - timedelta(days=1), expires_at=future)
        _make_cert(db, user=bob, ca=ca, issued_at=_NOW - timedelta(days=2), expires_at=future)

        # 1 expired certificate (past expiry, not revoked).
        _make_cert(db, user=alice, ca=ca, issued_at=past, expires_at=_NOW - timedelta(days=1))

        # 1 revoked-only certificate (still within validity window, revoked).
        rev_only = _make_cert(db, user=bob, ca=ca, issued_at=_NOW - timedelta(days=3), expires_at=future)
        _revoke(db, rev_only, when=_NOW - timedelta(hours=2))

        # 1 both-expired-and-revoked certificate: must count ONCE, as revoked
        # (precedence revoked > expired > valid, R7.3).
        both = _make_cert(db, user=alice, ca=ca, issued_at=past, expires_at=_NOW - timedelta(days=5))
        _revoke(db, both, when=_NOW - timedelta(days=4))

        # Signatures: 3 total.
        _sign(db, user=alice, cert=v1, when=_NOW - timedelta(hours=5))
        _sign(db, user=alice, cert=v1, when=_NOW - timedelta(hours=4))
        _sign(db, user=bob, cert=rev_only, when=_NOW - timedelta(hours=3))

        # Verifications: 2 total.
        _verify(db, user=alice, serial=v1.serial_number, label="VÁLIDO", when=_NOW - timedelta(hours=2))
        _verify(db, user=bob, serial=rev_only.serial_number, label="CERTIFICADO REVOCADO", when=_NOW - timedelta(hours=1))

        # AI alerts: 2 total.
        _alert(db, user=alice, when=_NOW - timedelta(hours=6))
        _alert(db, user=bob, when=_NOW - timedelta(hours=7))

        db.commit()

    headers = _bearer(client, "admin@example.test")
    resp = client.get("/api/dashboard/admin", headers=headers)
    assert resp.status_code == 200, resp.text
    body = resp.json()
    counts = body["counts"]

    assert counts["total_users"] == 3  # admin + alice + bob
    assert counts["certificates_issued"] == 5
    assert counts["valid_certificates"] == 2
    assert counts["expired_certificates"] == 1
    assert counts["revoked_certificates"] == 2  # revoked-only + both
    # Partition: valid + expired + revoked == issued (no double counting).
    assert (
        counts["valid_certificates"]
        + counts["expired_certificates"]
        + counts["revoked_certificates"]
        == counts["certificates_issued"]
    )
    assert counts["documents_signed"] == 3
    assert counts["documents_verified"] == 2
    assert counts["security_alerts"] == 2

    # Status-distribution chart mirrors the counts.
    dist = {p["label"]: p["value"] for p in body["charts"]["status_distribution"]}
    assert dist == {"valid": 2, "expired": 1, "revoked": 2}

    # Chart series totals equal the underlying row counts.
    assert sum(p["value"] for p in body["charts"]["issuance_over_time"]) == 5
    assert sum(p["value"] for p in body["charts"]["signing_activity"]) == 3
    assert sum(p["value"] for p in body["charts"]["alerts_over_time"]) == 2

    # Recent-activity feed is present and sourced from the audit log.
    assert len(body["recent_activity"]) >= 1
    assert "event_type" in body["recent_activity"][0]


def test_admin_dashboard_forbidden_for_non_admin(client: TestClient) -> None:
    """A normal user is denied the admin dashboard with 403 (R3.2)."""
    _register(client, email="user@example.test", name="User")
    headers = _bearer(client, "user@example.test")
    resp = client.get("/api/dashboard/admin", headers=headers)
    assert resp.status_code == 403


def test_admin_dashboard_requires_authentication(client: TestClient) -> None:
    """An unauthenticated caller is rejected with 401 (R2.3)."""
    resp = client.get("/api/dashboard/admin")
    assert resp.status_code == 401


# --- User feed is ownership-scoped (R15.1, R15.2) ----------------------------


def test_user_dashboard_is_ownership_scoped(
    client: TestClient, session_factory: sessionmaker[Session]
) -> None:
    """``/dashboard/me`` for user A returns only A's data, none of B's."""
    _register(client, email="usera@example.test", name="User A")
    _register(client, email="userb@example.test", name="User B")

    future = _NOW + timedelta(days=365)

    with session_factory() as db:
        ca = _ensure_ca(db)
        a = db.query(User).filter(User.email == "usera@example.test").one()
        b = db.query(User).filter(User.email == "userb@example.test").one()

        # User A: 2 certs (1 valid, 1 expired), 1 signature, 1 verification.
        a_valid = _make_cert(db, user=a, ca=ca, issued_at=_NOW - timedelta(days=1), expires_at=future)
        _make_cert(db, user=a, ca=ca, issued_at=_NOW - timedelta(days=400), expires_at=_NOW - timedelta(days=1))
        _sign(db, user=a, cert=a_valid, when=_NOW - timedelta(hours=2))
        _verify(db, user=a, serial=a_valid.serial_number, label="VÁLIDO", when=_NOW - timedelta(hours=1))

        # User B: 1 cert, 2 signatures, 1 verification — none of which A may see.
        b_cert = _make_cert(db, user=b, ca=ca, issued_at=_NOW - timedelta(days=1), expires_at=future)
        _sign(db, user=b, cert=b_cert, when=_NOW - timedelta(hours=3))
        _sign(db, user=b, cert=b_cert, when=_NOW - timedelta(hours=4))
        _verify(db, user=b, serial=b_cert.serial_number, label="VÁLIDO", when=_NOW - timedelta(hours=2))

        # Scoped audit events for each user.
        _audit(db, user_id=a.id, event_type="certificate_requested", when=_NOW - timedelta(minutes=30))
        _audit(db, user_id=a.id, event_type="document_signed", when=_NOW - timedelta(minutes=20))
        _audit(db, user_id=b.id, event_type="certificate_requested", when=_NOW - timedelta(minutes=10))

        a_valid_serial = a_valid.serial_number
        a_valid_id = a_valid.id
        b_cert_serial = b_cert.serial_number
        b_cert_id = b_cert.id
        db.commit()

    headers_a = _bearer(client, "usera@example.test")
    resp = client.get("/api/dashboard/me", headers=headers_a)
    assert resp.status_code == 200, resp.text
    body = resp.json()

    # A has exactly 2 certificates, 1 of them valid.
    assert len(body["certificates"]) == 2
    assert body["valid_certificate_count"] == 1
    serials = {c["serial_number"] for c in body["certificates"]}
    assert a_valid_serial in serials
    assert b_cert_serial not in serials  # B's cert is not visible to A.

    # A's signed documents (1), tied to A's own certificate, never B's (B has 2).
    assert len(body["signed_documents"]) == 1
    assert body["signed_documents"][0]["certificate_id"] == a_valid_id
    assert body["signed_documents"][0]["certificate_id"] != b_cert_id

    # A's latest verifications (1), tied to A's own certificate serial.
    assert len(body["latest_verifications"]) == 1
    assert body["latest_verifications"][0]["certificate_serial"] == a_valid_serial

    # Recent-activity feed contains only A's events (user_id == A), never B's.
    with session_factory() as db:
        a_id = db.query(User).filter(User.email == "usera@example.test").one().id
    assert len(body["recent_activity"]) >= 2
    assert all(entry["user_id"] == a_id for entry in body["recent_activity"])
    event_types = {entry["event_type"] for entry in body["recent_activity"]}
    assert "document_signed" in event_types


def test_user_dashboard_requires_authentication(client: TestClient) -> None:
    """An unauthenticated caller is rejected with 401 (R2.3)."""
    resp = client.get("/api/dashboard/me")
    assert resp.status_code == 401
