"""Integration tests for the certificate lifecycle endpoints (task 17.1).

Exercises the certificate routes wired in :func:`app.main.create_app` end to
end against an in-memory SQLite database, a deterministic JWT secret, and a
throwaway on-disk CA key store, covering every case the task lists:

* **issuance side effects + audit** — ``POST /certificates/request`` returns the
  public certificate metadata plus a one-time encrypted PKCS#8 private key
  (R6.3), persists a certificate row and never a private key, and writes the
  ``certificate_requested`` + ``certificate_issued`` audit pair (R6.4);
* **admin-wide listing** — ``GET /certificates`` is ownership-scoped for a
  normal user and returns every user's certificate for an admin (R7.4);
* **download format** — ``GET /certificates/{id}/download`` returns a PEM that
  parses as an X.509 certificate and carries no private-key material (R8.1);
* **revoke audit** — ``POST /certificates/{id}/revoke`` flips status to
  ``revoked`` and writes a ``certificate_revoked`` audit entry (R10.2, R10.3);
* **double-revoke rejection** — a second revoke of the same certificate is
  rejected (R10.5).

The database dependency is overridden with a shared in-memory SQLite session
(``StaticPool`` so every session sees the same rows) and ``get_settings`` is
overridden with a fixed-secret :class:`Settings` whose ``ca_key_path`` points at
a per-test temporary file, so the CA bootstrap writes its encrypted key into an
isolated location rather than the repo working tree.
"""

from __future__ import annotations

import sqlite3

import pytest
from cryptography.x509 import load_pem_x509_certificate
from fastapi.testclient import TestClient
from sqlalchemy import create_engine, event
from sqlalchemy.orm import Session, sessionmaker
from sqlalchemy.pool import StaticPool

from app.core import config
from app.core.config import Settings, get_settings
from app.core.database import get_db
from app.main import create_app
from app.models import Base, Certificate, Role, User

# A strong password satisfying the policy (account + key-protection, R6.5).
_GOOD_PASSWORD = "Str0ng-Passw0rd!"
_KEY_PASSWORD = "K3y-Pr0tect-Pass!"
_WEAK_KEY_PASSWORD = "short"

_TEST_JWT_SECRET = "certificate-lifecycle-test-secret"
_TEST_CA_PASSPHRASE = "certificate-lifecycle-test-ca-passphrase"


@pytest.fixture()
def test_settings(tmp_path) -> Settings:
    """Deterministic settings with an isolated on-disk CA key store.

    ``ca_key_path`` is a file under pytest's ``tmp_path`` so the CA bootstrap
    (triggered on first issuance / root / CRL access) writes its encrypted key
    into a throwaway location instead of the repository's ``./var`` directory.
    """
    return Settings(
        _env_file=None,
        JWT_SECRET=_TEST_JWT_SECRET,
        CA_KEY_PASSPHRASE=_TEST_CA_PASSPHRASE,
        CA_KEY_PATH=str(tmp_path / "ca_key.pem"),
    )


@pytest.fixture(autouse=True)
def _pin_settings(monkeypatch: pytest.MonkeyPatch, test_settings: Settings):
    """Pin every ``get_settings()`` call to the per-test settings.

    ``get_current_user`` -> ``verify_token`` and the CA service both call the
    module-level ``get_settings()`` directly; pinning it here ensures the login
    token and the protected routes share one JWT secret and that the CA always
    reads the isolated key path and passphrase.
    """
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


# --- Helpers -----------------------------------------------------------------


def _audit_events(session_factory: sessionmaker[Session]) -> list[str]:
    from app.models import AuditLog

    with session_factory() as db:
        rows = db.query(AuditLog).order_by(AuditLog.id.asc()).all()
        return [r.event_type for r in rows]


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


def _promote_to_admin(
    session_factory: sessionmaker[Session], email: str
) -> None:
    with session_factory() as db:
        admin_role = db.query(Role).filter(Role.name == "admin").one()
        user = db.query(User).filter(User.email == email.lower()).one()
        user.role_id = admin_role.id
        db.add(user)
        db.commit()


def _request_certificate(
    client: TestClient,
    headers: dict[str, str],
    *,
    key_password: str = _KEY_PASSWORD,
    key_algorithm: str = "rsa",
):
    return client.post(
        "/api/certificates/request",
        headers=headers,
        json={"key_password": key_password, "key_algorithm": key_algorithm},
    )


# --- Issuance side effects + audit (R6.3, R6.4) ------------------------------


def test_request_certificate_issues_cert_key_and_audits(
    client: TestClient, session_factory: sessionmaker[Session]
) -> None:
    """A certificate request returns public metadata + a one-time encrypted key,
    persists a certificate (no private key), and writes the requested/issued
    audit pair (R6.3, R6.4)."""
    _register(client, email="alice@example.test", name="Alice")
    headers = _bearer(client, "alice@example.test")

    resp = _request_certificate(client, headers)
    assert resp.status_code == 201, resp.text
    body = resp.json()

    cert = body["certificate"]
    assert cert["serial_number"]
    assert cert["status"] == "valid"
    # Subject embeds the identity common name (R4.3).
    assert "Alice" in cert["subject"]
    # The response carries public artifacts only — no private key field.
    assert "private_key" not in cert
    assert "cert_pem" in cert and cert["cert_pem"].startswith(
        "-----BEGIN CERTIFICATE-----"
    )

    # The one-time encrypted PKCS#8 private key is returned exactly once.
    enc = body["encrypted_private_key"]
    assert enc.startswith("-----BEGIN ENCRYPTED PRIVATE KEY-----")
    assert body["risk_level"] == "low"

    # Persisted certificate row carries only public material (R6.3): the
    # certificate table has no private-key column and none of its text columns
    # hold a private key.
    with session_factory() as db:
        row = db.query(Certificate).one()
        assert row.user_id is not None
        assert "PRIVATE KEY" not in row.cert_pem
        assert "PRIVATE KEY" not in row.public_key_pem

    # Audit trail: register, login, then the certificate request/issue pair (R6.4).
    assert _audit_events(session_factory) == [
        "user_registered",
        "login",
        "certificate_requested",
        "certificate_issued",
    ]


def test_request_certificate_ec_algorithm(client: TestClient) -> None:
    """An EC key request issues an ECDSA certificate (R6)."""
    _register(client, email="eve@example.test", name="Eve")
    headers = _bearer(client, "eve@example.test")
    resp = _request_certificate(client, headers, key_algorithm="ec")
    assert resp.status_code == 201, resp.text
    assert resp.json()["certificate"]["signature_algorithm"] == "ECDSA-SHA256"


def test_request_certificate_weak_key_password_rejected(
    client: TestClient, session_factory: sessionmaker[Session]
) -> None:
    """A weak key-protection password is rejected as a 422 policy violation and
    no certificate or issuance audit is written (R6.5)."""
    _register(client, email="weak@example.test", name="Weak")
    headers = _bearer(client, "weak@example.test")
    resp = _request_certificate(client, headers, key_password=_WEAK_KEY_PASSWORD)
    assert resp.status_code == 422
    assert resp.json()["detail"]["violations"]

    with session_factory() as db:
        assert db.query(Certificate).count() == 0
    # Only the register + login audit entries exist; nothing was issued.
    assert _audit_events(session_factory) == ["user_registered", "login"]


def test_request_certificate_requires_authentication(client: TestClient) -> None:
    """Requesting a certificate without a token is rejected with 401 (R2.3)."""
    resp = client.post(
        "/api/certificates/request",
        json={"key_password": _KEY_PASSWORD, "key_algorithm": "rsa"},
    )
    assert resp.status_code == 401


# --- Admin-wide listing (R7.1, R7.4) -----------------------------------------


def test_listing_is_ownership_scoped_and_admin_sees_all(
    client: TestClient, session_factory: sessionmaker[Session]
) -> None:
    """A user sees only their own certificates; an admin sees everyone's (R7.4)."""
    _register(client, email="user1@example.test", name="User One")
    _register(client, email="user2@example.test", name="User Two")
    _register(client, email="admin@example.test", name="Admin")

    h1 = _bearer(client, "user1@example.test")
    h2 = _bearer(client, "user2@example.test")
    assert _request_certificate(client, h1).status_code == 201
    assert _request_certificate(client, h2).status_code == 201

    # Each user sees exactly their own single certificate.
    list1 = client.get("/api/certificates", headers=h1).json()["certificates"]
    list2 = client.get("/api/certificates", headers=h2).json()["certificates"]
    assert len(list1) == 1
    assert len(list2) == 1
    assert "User One" in list1[0]["subject"]
    assert "User Two" in list2[0]["subject"]

    # Promote the third account and confirm it sees both certificates (R7.4).
    _promote_to_admin(session_factory, "admin@example.test")
    hadmin = _bearer(client, "admin@example.test")
    list_admin = client.get(
        "/api/certificates", headers=hadmin
    ).json()["certificates"]
    assert len(list_admin) == 2


def test_detail_denied_for_non_owner(client: TestClient) -> None:
    """A non-owner, non-admin cannot read another user's certificate (R7.2)."""
    _register(client, email="owner@example.test", name="Owner")
    _register(client, email="snoop@example.test", name="Snoop")
    howner = _bearer(client, "owner@example.test")
    hsnoop = _bearer(client, "snoop@example.test")

    cert_id = _request_certificate(client, howner).json()["certificate"]["id"]
    # Owner can read it; snoop gets a 404 (ownership isolation).
    assert client.get(f"/api/certificates/{cert_id}", headers=howner).status_code == 200
    assert client.get(f"/api/certificates/{cert_id}", headers=hsnoop).status_code == 404


# --- Download format (R8.1) --------------------------------------------------


def test_download_returns_parseable_pem_without_private_key(
    client: TestClient,
) -> None:
    """The download is a PEM that parses as X.509 and carries no private key (R8.1)."""
    _register(client, email="dl@example.test", name="Downloader")
    headers = _bearer(client, "dl@example.test")
    issue = _request_certificate(client, headers).json()
    cert_id = issue["certificate"]["id"]
    expected_serial = issue["certificate"]["serial_number"]

    resp = client.get(
        f"/api/certificates/{cert_id}/download", headers=headers
    )
    assert resp.status_code == 200
    assert resp.headers["content-type"].startswith("application/x-pem-file")

    pem = resp.content
    assert b"-----BEGIN CERTIFICATE-----" in pem
    assert b"PRIVATE KEY" not in pem

    # The PEM parses as a real X.509 certificate with the expected serial.
    parsed = load_pem_x509_certificate(pem)
    assert format(parsed.serial_number, "x") == expected_serial


def test_download_denied_for_non_owner(client: TestClient) -> None:
    """A non-owner cannot download another user's certificate (R8/R7.2)."""
    _register(client, email="downer@example.test", name="Downer")
    _register(client, email="thief@example.test", name="Thief")
    howner = _bearer(client, "downer@example.test")
    hthief = _bearer(client, "thief@example.test")
    cert_id = _request_certificate(client, howner).json()["certificate"]["id"]
    assert (
        client.get(
            f"/api/certificates/{cert_id}/download", headers=hthief
        ).status_code
        == 404
    )


# --- Revoke audit + double-revoke rejection (R10.2, R10.3, R10.5) ------------


def test_revoke_flips_status_and_audits(
    client: TestClient, session_factory: sessionmaker[Session]
) -> None:
    """Revoking a certificate flips its status to ``revoked`` and writes a
    ``certificate_revoked`` audit entry (R10.2, R10.3)."""
    _register(client, email="rev@example.test", name="Revoker")
    headers = _bearer(client, "rev@example.test")
    cert_id = _request_certificate(client, headers).json()["certificate"]["id"]

    resp = client.post(f"/api/certificates/{cert_id}/revoke", headers=headers)
    assert resp.status_code == 200, resp.text
    assert resp.json()["revoked"] is True

    # The certificate now reports ``revoked`` on both detail and listing (R10.2).
    detail = client.get(f"/api/certificates/{cert_id}", headers=headers).json()
    assert detail["status"] == "revoked"

    # A ``certificate_revoked`` audit entry was written (R10.3).
    assert "certificate_revoked" in _audit_events(session_factory)


def test_double_revoke_is_rejected(
    client: TestClient, session_factory: sessionmaker[Session]
) -> None:
    """A second revoke of an already-revoked certificate is rejected (R10.5)."""
    _register(client, email="dbl@example.test", name="Double")
    headers = _bearer(client, "dbl@example.test")
    cert_id = _request_certificate(client, headers).json()["certificate"]["id"]

    first = client.post(f"/api/certificates/{cert_id}/revoke", headers=headers)
    assert first.status_code == 200
    second = client.post(f"/api/certificates/{cert_id}/revoke", headers=headers)
    assert second.status_code == 409
    assert "already" in second.json()["detail"].lower()

    # Status stays revoked after the rejected repeat, and only one CRL entry exists.
    from app.models import RevokedCertificate

    detail = client.get(f"/api/certificates/{cert_id}", headers=headers).json()
    assert detail["status"] == "revoked"
    with session_factory() as db:
        assert db.query(RevokedCertificate).count() == 1


def test_revoke_denied_for_non_owner(client: TestClient) -> None:
    """A non-owner cannot revoke another user's certificate (R10.1)."""
    _register(client, email="rowner@example.test", name="ROwner")
    _register(client, email="rattacker@example.test", name="RAttacker")
    howner = _bearer(client, "rowner@example.test")
    hattacker = _bearer(client, "rattacker@example.test")
    cert_id = _request_certificate(client, howner).json()["certificate"]["id"]
    assert (
        client.post(
            f"/api/certificates/{cert_id}/revoke", headers=hattacker
        ).status_code
        == 404
    )


# --- Public CA + CRL endpoints (R5.3, R10) -----------------------------------


def test_root_pem_is_public_and_parseable(client: TestClient) -> None:
    """``GET /ca/root.pem`` is public and returns a parseable root certificate (R5.3)."""
    resp = client.get("/api/ca/root.pem")
    assert resp.status_code == 200
    pem = resp.content
    assert b"-----BEGIN CERTIFICATE-----" in pem
    cert = load_pem_x509_certificate(pem)
    # Self-signed root: subject == issuer.
    assert cert.subject == cert.issuer


def test_crl_reflects_revocation(client: TestClient) -> None:
    """``GET /crl.pem`` is public and lists a revoked certificate's serial (R10)."""
    from cryptography.x509 import load_pem_x509_crl

    _register(client, email="crl@example.test", name="CRLer")
    headers = _bearer(client, "crl@example.test")
    issue = _request_certificate(client, headers).json()["certificate"]
    cert_id = issue["id"]
    serial_int = int(issue["serial_number"], 16)

    # Before revocation the serial is absent from the CRL.
    before = load_pem_x509_crl(client.get("/api/crl.pem").content)
    assert before.get_revoked_certificate_by_serial_number(serial_int) is None

    client.post(f"/api/certificates/{cert_id}/revoke", headers=headers)

    after = load_pem_x509_crl(client.get("/api/crl.pem").content)
    assert after.get_revoked_certificate_by_serial_number(serial_int) is not None


# --- History (R9.1) ----------------------------------------------------------


def test_history_is_reverse_chronological_and_scoped(client: TestClient) -> None:
    """``GET /certificates/history`` returns the caller's events, newest first (R9.1)."""
    _register(client, email="hist@example.test", name="Hist")
    headers = _bearer(client, "hist@example.test")
    cert_id = _request_certificate(client, headers).json()["certificate"]["id"]
    client.post(f"/api/certificates/{cert_id}/revoke", headers=headers)

    events = client.get("/api/certificates/history", headers=headers).json()
    types = [e["event_type"] for e in events]
    # The caller's certificate events are present.
    assert "certificate_requested" in types
    assert "certificate_issued" in types
    assert "certificate_revoked" in types
    # Non-increasing by timestamp.
    timestamps = [e["timestamp"] for e in events]
    assert timestamps == sorted(timestamps, reverse=True)
