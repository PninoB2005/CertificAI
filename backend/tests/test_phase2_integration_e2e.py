"""Phase 2 integration checkpoint — end-to-end certificate lifecycle (task 19).

This is the Phase 2 integration gate. Where :mod:`test_certificate_lifecycle_endpoints`
exercises each route in isolation, this module runs the *whole* lifecycle as a
single story against the HTTP API and adds the cryptographic cross-checks the
checkpoint calls for (R5.1, R6.1, R10.1):

1. **Bootstrap** — ``GET /api/ca/root.pem`` returns a parseable, self-signed
   root with ``BasicConstraints(ca=True)`` (R5.1).
2. **Register + login** a user to obtain a bearer token (R1/R2), establishing
   the authenticated identity whose name lands in the issued subject (R4.3).
3. **Issue** — ``POST /api/certificates/request`` returns the public metadata
   plus the one-time encrypted PKCS#8 private key (R6.1, R6.3). The issued
   certificate's signature **verifies under the bootstrapped root** and its
   issuer equals the root subject (chain of trust, R6.1/R6.2). No private key
   is persisted server-side (R6.3/R11.5).
4. **Download** — ``GET /api/certificates/{id}/download`` returns a PEM that
   parses as X.509 and contains no private-key material (R8.1).
5. **Revoke** — ``POST /api/certificates/{id}/revoke`` transitions status
   ``valid`` -> ``revoked`` (R10.1).
6. **CRL** — ``GET /api/crl.pem`` returns a CRL that verifies under the root
   public key and whose revoked-serial set contains the revoked certificate
   (R10.1).

The fixtures mirror the Phase 2 lifecycle test: a shared in-memory SQLite
database (``StaticPool``), a pinned deterministic ``Settings`` whose CA key path
is an isolated temp file, and ``get_settings`` monkeypatched at the module level
so the login token and the CA service agree on the JWT secret and key store.
PostgreSQL is intentionally not exercised here (the TestClient path is DB-engine
agnostic); live-Postgres validation is deferred to deployment.
"""

from __future__ import annotations

import sqlite3

import pytest
from cryptography import x509
from cryptography.hazmat.primitives.asymmetric import ec, padding, rsa
from cryptography.x509.oid import ExtensionOID, NameOID
from fastapi.testclient import TestClient
from sqlalchemy import create_engine, event
from sqlalchemy.orm import Session, sessionmaker
from sqlalchemy.pool import StaticPool

from app.core import config
from app.core.config import Settings, get_settings
from app.core.database import get_db
from app.main import create_app
from app.models import Base, Certificate, Role, User

_GOOD_PASSWORD = "Str0ng-Passw0rd!"
_KEY_PASSWORD = "K3y-Pr0tect-Pass!"

_TEST_JWT_SECRET = "phase2-e2e-test-secret"
_TEST_CA_PASSPHRASE = "phase2-e2e-test-ca-passphrase"


@pytest.fixture()
def test_settings(tmp_path) -> Settings:
    """Deterministic settings with an isolated on-disk CA key store."""
    return Settings(
        _env_file=None,
        JWT_SECRET=_TEST_JWT_SECRET,
        CA_KEY_PASSPHRASE=_TEST_CA_PASSPHRASE,
        CA_KEY_PATH=str(tmp_path / "ca_key.pem"),
    )


@pytest.fixture(autouse=True)
def _pin_settings(monkeypatch: pytest.MonkeyPatch, test_settings: Settings):
    """Pin every ``get_settings()`` call to the per-test settings."""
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


def _verify_signed_by(child: x509.Certificate, issuer: x509.Certificate) -> bool:
    """True iff ``child`` carries a signature made by ``issuer``'s private key."""
    issuer_pubkey = issuer.public_key()
    try:
        if isinstance(issuer_pubkey, rsa.RSAPublicKey):
            issuer_pubkey.verify(
                child.signature,
                child.tbs_certificate_bytes,
                padding.PKCS1v15(),
                child.signature_hash_algorithm,
            )
        elif isinstance(issuer_pubkey, ec.EllipticCurvePublicKey):
            issuer_pubkey.verify(
                child.signature,
                child.tbs_certificate_bytes,
                ec.ECDSA(child.signature_hash_algorithm),
            )
        else:  # pragma: no cover - CA key is RSA by construction
            raise AssertionError(f"unexpected issuer key type: {type(issuer_pubkey)!r}")
    except Exception:  # noqa: BLE001 - cryptography.InvalidSignature et al.
        return False
    return True


# --- The Phase 2 integration story -------------------------------------------


def test_phase2_full_certificate_lifecycle_end_to_end(
    client: TestClient, session_factory: sessionmaker[Session]
) -> None:
    """Bootstrap -> issue -> download -> revoke -> CRL, with chain verification.

    Drives the complete Phase 2 lifecycle through the public HTTP API and
    asserts the cryptographic relationships the checkpoint requires: the issued
    certificate chains to the bootstrapped root, no private key is persisted,
    the download is key-free PEM, revocation flips the status, and the CRL —
    itself signed by the CA — lists the revoked serial.
    """
    # 1) Bootstrap: the public root is a self-signed CA certificate (R5.1).
    root_resp = client.get("/api/ca/root.pem")
    assert root_resp.status_code == 200, root_resp.text
    root = x509.load_pem_x509_certificate(root_resp.content)
    assert root.subject == root.issuer  # self-signed
    basic = root.extensions.get_extension_for_oid(
        ExtensionOID.BASIC_CONSTRAINTS
    ).value
    assert basic.ca is True  # it is a CA anchor
    assert _verify_signed_by(root, root) is True  # self-signature verifies

    # 2) Register + login (R1/R2) — the authenticated identity.
    _register(client, email="carol@example.test", name="Carol Phase2")
    headers = _bearer(client, "carol@example.test")

    # 3) Issue: one-time encrypted key returned, cert chains to the root (R6).
    issue_resp = client.post(
        "/api/certificates/request",
        headers=headers,
        json={"key_password": _KEY_PASSWORD, "key_algorithm": "rsa"},
    )
    assert issue_resp.status_code == 201, issue_resp.text
    body = issue_resp.json()

    cert_view = body["certificate"]
    cert_id = cert_view["id"]
    serial_hex = cert_view["serial_number"]
    assert cert_view["status"] == "valid"
    assert "Carol Phase2" in cert_view["subject"]
    # Response contract matches the backend schema exactly (reconciliation).
    assert set(body.keys()) == {
        "certificate",
        "encrypted_private_key",
        "risk_level",
    }
    enc_key = body["encrypted_private_key"]
    assert enc_key.startswith("-----BEGIN ENCRYPTED PRIVATE KEY-----")
    assert body["risk_level"] in {"low", "medium", "high"}

    # Chain of trust: the issued leaf verifies under the bootstrapped root and
    # its issuer equals the root subject (R6.1/R6.2).
    leaf = x509.load_pem_x509_certificate(cert_view["cert_pem"].encode("ascii"))
    assert _verify_signed_by(leaf, root) is True
    assert leaf.issuer == root.subject
    cn = leaf.subject.get_attributes_for_oid(NameOID.COMMON_NAME)[0].value
    assert cn == "Carol Phase2"

    # No private key is persisted anywhere on the certificate row (R6.3/R11.5).
    with session_factory() as db:
        row = db.query(Certificate).one()
        assert "PRIVATE KEY" not in row.cert_pem
        assert "PRIVATE KEY" not in row.public_key_pem

    # 4) Download: parseable PEM, no private-key material (R8.1).
    dl = client.get(f"/api/certificates/{cert_id}/download", headers=headers)
    assert dl.status_code == 200
    assert dl.headers["content-type"].startswith("application/x-pem-file")
    assert b"-----BEGIN CERTIFICATE-----" in dl.content
    assert b"PRIVATE KEY" not in dl.content
    downloaded = x509.load_pem_x509_certificate(dl.content)
    assert format(downloaded.serial_number, "x") == serial_hex
    assert downloaded == leaf  # the download is exactly the issued leaf

    # 5) Revoke: status transitions valid -> revoked (R10.1).
    serial_int = int(serial_hex, 16)
    before_crl = x509.load_pem_x509_crl(client.get("/api/crl.pem").content)
    assert (
        before_crl.get_revoked_certificate_by_serial_number(serial_int) is None
    )

    rev = client.post(f"/api/certificates/{cert_id}/revoke", headers=headers)
    assert rev.status_code == 200, rev.text
    assert rev.json()["revoked"] is True

    detail = client.get(f"/api/certificates/{cert_id}", headers=headers).json()
    assert detail["status"] == "revoked"

    # 6) CRL export: CA-signed and contains the revoked serial (R10.1).
    crl_resp = client.get("/api/crl.pem")
    assert crl_resp.status_code == 200
    crl = x509.load_pem_x509_crl(crl_resp.content)
    assert crl.is_signature_valid(root.public_key()) is True
    assert crl.issuer == root.subject
    assert (
        crl.get_revoked_certificate_by_serial_number(serial_int) is not None
    )


def test_phase2_lifecycle_with_ec_key(client: TestClient) -> None:
    """The same lifecycle holds for an EC-keyed certificate (R6).

    The leaf carries an EC public key but is still signed by the RSA root, so
    the chain verification uses the root's RSA key regardless of the leaf key
    type — the checkpoint's "either algorithm" guarantee.
    """
    root = x509.load_pem_x509_certificate(client.get("/api/ca/root.pem").content)
    _register(client, email="dan@example.test", name="Dan EC")
    headers = _bearer(client, "dan@example.test")

    issue = client.post(
        "/api/certificates/request",
        headers=headers,
        json={"key_password": _KEY_PASSWORD, "key_algorithm": "ec"},
    )
    assert issue.status_code == 201, issue.text
    cert_view = issue.json()["certificate"]
    assert cert_view["signature_algorithm"] == "ECDSA-SHA256"

    leaf = x509.load_pem_x509_certificate(cert_view["cert_pem"].encode("ascii"))
    assert isinstance(leaf.public_key(), ec.EllipticCurvePublicKey)
    # Signed by the RSA root — chain still verifies.
    assert _verify_signed_by(leaf, root) is True

    # Revoke and confirm it appears in the CRL (R10.1).
    cert_id = cert_view["id"]
    client.post(f"/api/certificates/{cert_id}/revoke", headers=headers)
    crl = x509.load_pem_x509_crl(client.get("/api/crl.pem").content)
    serial_int = int(cert_view["serial_number"], 16)
    assert crl.get_revoked_certificate_by_serial_number(serial_int) is not None
