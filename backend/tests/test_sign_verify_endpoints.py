"""Integration tests for the sign/verify endpoints (task 23.1).

Exercises ``POST /api/sign`` and ``POST /api/verify`` end to end against an
in-memory SQLite database, a deterministic JWT secret, and a throwaway on-disk
CA key store — the same harness as
``tests/test_certificate_lifecycle_endpoints.py`` — covering every case the task
lists:

* **successful sign artifacts** — a valid request returns a ZIP bundling the
  original PDF, the detached ``.sig`` envelope, and the signer certificate
  (R11.4), persists a ``digital_signatures`` metadata row with no private key
  (R11.5), and writes a ``document_signed`` audit entry;
* **wrong-password abort** — a bad key password returns 400 with code
  ``key_decrypt_failed`` and persists no signature (R11.2);
* **key-cert mismatch abort** — signing with a certificate whose key is not the
  supplied key returns 400 with code ``key_cert_mismatch`` (R11.3);
* **verification detail output + persistence** — ``POST /verify`` over a real
  signed artifact returns the full structured result (R12.10), persists a
  ``verification_records`` row, and writes a ``document_verified`` audit entry.

Real artifacts are built in-process: each signer registers, requests a
certificate (which returns the one-time encrypted PKCS#8 key), and signs a small
PDF through the endpoint, so the signature verified later is genuine rather than
hand-rolled.
"""

from __future__ import annotations

import io
import json
import sqlite3
import zipfile

import pytest
from fastapi.testclient import TestClient
from sqlalchemy import create_engine, event
from sqlalchemy.orm import Session, sessionmaker
from sqlalchemy.pool import StaticPool

from app.core import config
from app.core.config import Settings, get_settings
from app.core.database import get_db
from app.main import create_app
from app.models import Base, DigitalSignature, Role, User, VerificationRecord
from app.services import verification_service

_GOOD_PASSWORD = "Str0ng-Passw0rd!"
_KEY_PASSWORD = "K3y-Pr0tect-Pass!"
_WRONG_KEY_PASSWORD = "Wr0ng-Pass-Word!"

_TEST_JWT_SECRET = "sign-verify-test-secret"
_TEST_CA_PASSPHRASE = "sign-verify-test-ca-passphrase"

# A minimal but valid PDF payload: carries the ``%PDF-`` magic marker so it
# passes upload validation (R11.6) without pulling in a PDF library.
_PDF_BYTES = b"%PDF-1.4\n1 0 obj<<>>endobj\ntrailer<<>>\n%%EOF\n"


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


def _issue_certificate(
    client: TestClient, headers: dict[str, str], *, key_algorithm: str = "rsa"
) -> tuple[dict, str]:
    """Issue a certificate and return (certificate view, encrypted key PEM)."""
    resp = client.post(
        "/api/certificates/request",
        headers=headers,
        json={"key_password": _KEY_PASSWORD, "key_algorithm": key_algorithm},
    )
    assert resp.status_code == 201, resp.text
    body = resp.json()
    return body["certificate"], body["encrypted_private_key"]


def _sign(
    client: TestClient,
    headers: dict[str, str],
    *,
    pdf_bytes: bytes,
    encrypted_key_pem: str,
    key_password: str,
    certificate_id: int | None = None,
    certificate_pem: str | None = None,
):
    """POST /api/sign with the given artifacts as multipart form data."""
    files = {
        "document": ("document.pdf", pdf_bytes, "application/pdf"),
        "encrypted_private_key": (
            "key.pem",
            encrypted_key_pem.encode("ascii"),
            "application/x-pem-file",
        ),
    }
    data: dict[str, str] = {"key_password": key_password}
    if certificate_id is not None:
        data["certificate_id"] = str(certificate_id)
    if certificate_pem is not None:
        data["certificate_pem"] = certificate_pem
    return client.post("/api/sign", headers=headers, files=files, data=data)


def _unzip(archive: bytes) -> dict[str, bytes]:
    with zipfile.ZipFile(io.BytesIO(archive)) as zf:
        return {name: zf.read(name) for name in zf.namelist()}


# --- Successful sign artifacts (R11.4, R11.5) --------------------------------


def test_sign_returns_artifacts_persists_metadata_and_audits(
    client: TestClient, session_factory: sessionmaker[Session]
) -> None:
    """A valid sign returns the PDF + .sig + cert bundle, persists signature
    metadata without a private key (R11.5), and audits ``document_signed``."""
    _register(client, email="signer@example.test", name="Signer")
    headers = _bearer(client, "signer@example.test")
    cert, enc_key = _issue_certificate(client, headers)

    resp = _sign(
        client,
        headers,
        pdf_bytes=_PDF_BYTES,
        encrypted_key_pem=enc_key,
        key_password=_KEY_PASSWORD,
        certificate_id=cert["id"],
    )
    assert resp.status_code == 200, resp.text
    assert resp.headers["content-type"].startswith("application/zip")

    members = _unzip(resp.content)
    # All three detached artifacts travel together (R11.4).
    assert set(members) == {"document.pdf", "signature.sig", "certificate.pem"}
    # The original PDF is returned unchanged, not an embedded-signature PDF.
    assert members["document.pdf"] == _PDF_BYTES
    envelope = json.loads(members["signature.sig"])
    assert envelope["document_sha256"] == resp.headers["X-Document-SHA256"]
    assert envelope["algorithm"] == "RSA-PSS-SHA256"
    # The certificate artifact is a real certificate PEM, never a private key.
    assert members["certificate.pem"].startswith(b"-----BEGIN CERTIFICATE-----")
    assert b"PRIVATE KEY" not in members["certificate.pem"]

    # A digital_signatures row persists digest + metadata only (R11.5).
    with session_factory() as db:
        row = db.query(DigitalSignature).one()
        assert row.document_sha256 == envelope["document_sha256"]
        assert row.algorithm == "RSA-PSS-SHA256"
        assert row.certificate_id == cert["id"]

    assert "document_signed" in _audit_events(session_factory)


# --- Wrong-password abort (R11.2) --------------------------------------------


def test_sign_wrong_password_aborts_without_signature(
    client: TestClient, session_factory: sessionmaker[Session]
) -> None:
    """A wrong key password aborts with 400 ``key_decrypt_failed`` and persists
    no signature (R11.2)."""
    _register(client, email="wp@example.test", name="WrongPass")
    headers = _bearer(client, "wp@example.test")
    cert, enc_key = _issue_certificate(client, headers)

    resp = _sign(
        client,
        headers,
        pdf_bytes=_PDF_BYTES,
        encrypted_key_pem=enc_key,
        key_password=_WRONG_KEY_PASSWORD,
        certificate_id=cert["id"],
    )
    assert resp.status_code == 400, resp.text
    assert resp.json()["detail"]["code"] == "key_decrypt_failed"

    # No signature was produced or persisted (R11.2).
    with session_factory() as db:
        assert db.query(DigitalSignature).count() == 0


# --- Key-certificate mismatch abort (R11.3) ----------------------------------


def test_sign_key_cert_mismatch_aborts(
    client: TestClient, session_factory: sessionmaker[Session]
) -> None:
    """Signing with a certificate whose public key does not match the supplied
    private key aborts with 400 ``key_cert_mismatch`` (R11.3)."""
    _register(client, email="m1@example.test", name="MismatchOne")
    _register(client, email="m2@example.test", name="MismatchTwo")
    h1 = _bearer(client, "m1@example.test")
    h2 = _bearer(client, "m2@example.test")

    # Signer one's key, but signer two's certificate PEM — the key does not
    # correspond to the certificate.
    _cert1, enc_key1 = _issue_certificate(client, h1)
    cert2, _enc_key2 = _issue_certificate(client, h2)

    resp = _sign(
        client,
        h1,
        pdf_bytes=_PDF_BYTES,
        encrypted_key_pem=enc_key1,
        key_password=_KEY_PASSWORD,
        certificate_pem=cert2["cert_pem"],
    )
    assert resp.status_code == 400, resp.text
    assert resp.json()["detail"]["code"] == "key_cert_mismatch"

    with session_factory() as db:
        assert db.query(DigitalSignature).count() == 0


# --- Verification detail output + persistence (R12.10) -----------------------


def test_verify_returns_detail_persists_record_and_audits(
    client: TestClient, session_factory: sessionmaker[Session]
) -> None:
    """Verifying a genuine signed artifact returns the full structured result
    (R12.10), persists a verification_records row, and audits
    ``document_verified``."""
    _register(client, email="verifier@example.test", name="Verifier")
    headers = _bearer(client, "verifier@example.test")
    cert, enc_key = _issue_certificate(client, headers)

    signed = _sign(
        client,
        headers,
        pdf_bytes=_PDF_BYTES,
        encrypted_key_pem=enc_key,
        key_password=_KEY_PASSWORD,
        certificate_id=cert["id"],
    )
    assert signed.status_code == 200
    members = _unzip(signed.content)

    files = {
        "document": ("document.pdf", members["document.pdf"], "application/pdf"),
        "signature": ("signature.sig", members["signature.sig"], "application/octet-stream"),
        "certificate": ("certificate.pem", members["certificate.pem"], "application/x-pem-file"),
    }
    resp = client.post("/api/verify", headers=headers, files=files)
    assert resp.status_code == 200, resp.text
    body = resp.json()

    # A freshly issued, untampered, trusted certificate verifies as valid.
    assert body["overall_label"] == verification_service.LABEL_VALID
    assert body["signature_valid"] is True
    assert body["certificate_serial"] == cert["serial_number"]
    assert body["signature_algorithm"] == "RSA-PSS-SHA256"
    assert body["computed_sha256"] == signed.headers["X-Document-SHA256"]
    # The full per-check map is reported (R12.10).
    assert set(body["checks"]) == {
        verification_service.CHECK_DIGEST_MATCH,
        verification_service.CHECK_SIGNATURE_VALID,
        verification_service.CHECK_TRUSTED,
        verification_service.CHECK_NOT_EXPIRED,
        verification_service.CHECK_NOT_REVOKED,
    }
    assert all(body["checks"].values())
    assert body["certificate_holder"]
    assert body["certificate_issuer"]
    assert body["validation_date"]

    # A verification_records row persists the label + per-check map (R12.10).
    with session_factory() as db:
        row = db.query(VerificationRecord).one()
        assert row.result_label == verification_service.LABEL_VALID
        assert row.certificate_serial == cert["serial_number"]
        assert row.document_sha256 == body["computed_sha256"]
        assert json.loads(row.checks_json) == body["checks"]

    assert "document_verified" in _audit_events(session_factory)


def test_verify_tampered_document_reports_altered(
    client: TestClient, session_factory: sessionmaker[Session]
) -> None:
    """Verifying a mutated PDF against a genuine signature reports
    DOCUMENTO ALTERADO and still returns 200 with a persisted record (R12.4,
    R12.10)."""
    _register(client, email="tamper@example.test", name="Tamper")
    headers = _bearer(client, "tamper@example.test")
    cert, enc_key = _issue_certificate(client, headers)

    signed = _sign(
        client,
        headers,
        pdf_bytes=_PDF_BYTES,
        encrypted_key_pem=enc_key,
        key_password=_KEY_PASSWORD,
        certificate_id=cert["id"],
    )
    members = _unzip(signed.content)

    tampered = _PDF_BYTES + b"\n% injected\n"
    files = {
        "document": ("document.pdf", tampered, "application/pdf"),
        "signature": ("signature.sig", members["signature.sig"], "application/octet-stream"),
        "certificate": ("certificate.pem", members["certificate.pem"], "application/x-pem-file"),
    }
    resp = client.post("/api/verify", headers=headers, files=files)
    assert resp.status_code == 200, resp.text
    body = resp.json()
    assert body["overall_label"] == verification_service.LABEL_TAMPERED
    assert body["checks"][verification_service.CHECK_DIGEST_MATCH] is False

    with session_factory() as db:
        row = db.query(VerificationRecord).one()
        assert row.result_label == verification_service.LABEL_TAMPERED


# --- Auth + request-contract guards ------------------------------------------


def test_sign_requires_authentication(client: TestClient) -> None:
    """Signing without a token is rejected with 401 (R2.3)."""
    files = {
        "document": ("document.pdf", _PDF_BYTES, "application/pdf"),
        "encrypted_private_key": ("key.pem", b"not-a-key", "application/x-pem-file"),
    }
    resp = client.post(
        "/api/sign", files=files, data={"key_password": _KEY_PASSWORD}
    )
    assert resp.status_code == 401


def test_sign_rejects_non_pdf_upload(client: TestClient) -> None:
    """A non-PDF document upload is rejected with 422 (R11.6)."""
    _register(client, email="np@example.test", name="NonPdf")
    headers = _bearer(client, "np@example.test")
    _cert, enc_key = _issue_certificate(client, headers)
    resp = _sign(
        client,
        headers,
        pdf_bytes=b"not a pdf at all",
        encrypted_key_pem=enc_key,
        key_password=_KEY_PASSWORD,
        certificate_pem="-----BEGIN CERTIFICATE-----\nx\n-----END CERTIFICATE-----\n",
    )
    assert resp.status_code == 422


def test_sign_requires_exactly_one_certificate_selector(
    client: TestClient,
) -> None:
    """Supplying neither certificate_id nor certificate_pem is a 422 (contract)."""
    _register(client, email="sel@example.test", name="Selector")
    headers = _bearer(client, "sel@example.test")
    _cert, enc_key = _issue_certificate(client, headers)
    resp = _sign(
        client,
        headers,
        pdf_bytes=_PDF_BYTES,
        encrypted_key_pem=enc_key,
        key_password=_KEY_PASSWORD,
    )
    assert resp.status_code == 422
    assert resp.json()["detail"]["code"] == "certificate_selection"
