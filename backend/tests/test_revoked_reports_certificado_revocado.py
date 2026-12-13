"""Property 23 — Revocation detection in verification.

For every certificate whose serial is in the CRL, :func:`app.services.
verification_service.verify_document` reports the overall label
``CERTIFICADO REVOCADO``.

Validates: Requirements 12.7

Why this isolates R12.7
-----------------------
The overall label is chosen by a fixed precedence (tamper > invalid signature >
untrusted > revoked > expired > valid). For ``CERTIFICADO REVOCADO`` to be the
*reported* label, every higher-precedence check must pass and only the
CRL-membership check may fail. So each signer in the pool is deliberately
constructed to be:

* **trusted** — the certificate is CA-issued by the same Root CA that
  ``verify_document`` reads back through ``ca_service.root_certificate_pem``;
* **in-date** — verification runs with ``now`` inside the certificate's validity
  window, so ``not_expired`` is true;
* **matching + untampered** — the document is signed with the key that matches
  the certificate and verified unmodified, so ``digest_match`` and
  ``signature_valid`` are both true.

Then the certificate's serial is added to the CRL (revoked). The only check that
can flip is ``not_revoked``; the label must therefore be ``CERTIFICADO REVOCADO``
while ``signature_valid`` stays true (R12.9) — signature validity is reported
independently of the revocation outcome.

How revocation is applied
-------------------------
Each signer's certificate is persisted in the ``certificates`` table and owned
by a real user, so revocation goes through the production path
:func:`certificate_service.revoke_certificate`, which inserts the
``revoked_certificates`` row that :func:`certificate_service.is_revoked` (and
hence ``verify_document``) queries by serial. This exercises the same CRL
membership mechanism the service relies on, not a bypass.

Test setup
----------
Key-pair + certificate generation (RSA dominates) is the expensive part, so a
small module-level pool of pre-built, persisted, *revoked* signer bundles
(encrypted key + matching CA-issued, persisted, revoked certificate; mixing RSA
and EC) and a single shared in-memory SQLite CA are created once. Hypothesis then
only picks *which* signer and *which* document to sign. The deadline is disabled
and slow/large health checks suppressed; the property still runs >=100 examples.
"""

from __future__ import annotations

import tempfile
from dataclasses import dataclass
from datetime import datetime, timezone
from pathlib import Path

from hypothesis import HealthCheck, given, settings
from hypothesis import strategies as st
from sqlalchemy import create_engine
from sqlalchemy.orm import Session, sessionmaker
from sqlalchemy.pool import StaticPool

from app.core.config import Settings
from app.models import Base
from app.models.certificate import Certificate
from app.models.certificate_authority import CertificateAuthority
from app.models.role import Role
from app.models.user import User
from app.services import ca_service, certificate_service, crypto_service
from app.services.signing_service import sign_document
from app.services.verification_service import (
    CHECK_NOT_REVOKED,
    CHECK_SIGNATURE_VALID,
    LABEL_REVOKED,
    LABEL_VALID,
    verify_document,
)

_TEST_JWT_SECRET = "revoked-detection-prop23-secret"
_CA_NAME = "CertificAI Root CA"
_CA_PASSPHRASE = "Str0ng-CA-Pass!"
_KEY_PASSWORD = "S1gn-Key-P@ss!"


def _make_settings(ca_key_path: str) -> Settings:
    return Settings(
        _env_file=None,
        JWT_SECRET=_TEST_JWT_SECRET,
        CA_KEY_PASSPHRASE=_CA_PASSPHRASE,
        CA_KEY_PATH=ca_key_path,
        CA_NAME=_CA_NAME,
    )


def _make_engine_session() -> tuple[object, Session]:
    """Create a persistent in-memory SQLite engine + session with the schema.

    The engine is returned alongside the session so it stays referenced for the
    life of the module (a ``StaticPool`` in-memory DB is discarded once its
    engine is garbage-collected).
    """
    engine = create_engine(
        "sqlite://",
        connect_args={"check_same_thread": False},
        poolclass=StaticPool,
    )
    Base.metadata.create_all(engine)
    session = sessionmaker(bind=engine, autoflush=False, expire_on_commit=False)()
    return engine, session


@dataclass(frozen=True)
class _SignerBundle:
    """A trusted, in-date, *revoked* signer.

    Carries the encrypted key + matching CA-issued certificate, plus a ``now``
    instant guaranteed to fall inside the certificate's validity window so the
    only failing check at verification time is CRL membership.
    """

    encrypted_key_pem: bytes
    cert_pem: str
    now: datetime


# A single CA/session shared by the pool build and the verification calls: the
# certificates must be issued by the same root that ``verify_document`` reads
# back through ``ca_service.root_certificate_pem`` for them to be trusted, and
# the revocation rows must live in the same DB ``verify_document`` queries.
_TMPDIR = tempfile.TemporaryDirectory()
_SETTINGS = _make_settings(str(Path(_TMPDIR.name) / "ca_key.pem"))
_ENGINE, _DB = _make_engine_session()


def _seed_user(db: Session, *, email: str, role_name: str = "user") -> User:
    """Create (or reuse) a role and a user with that role (owner of a cert)."""
    role = db.query(Role).filter(Role.name == role_name).first()
    if role is None:
        role = Role(name=role_name)
        db.add(role)
        db.flush()
    user = User(
        email=email,
        name="Holder",
        password_hash="x",
        role_id=role.id,
    )
    db.add(user)
    db.commit()
    db.refresh(user)
    return user


def _build_signer_pool() -> list[_SignerBundle]:
    """Pre-build trusted, persisted, revoked signer bundles (mix of RSA and EC).

    For each spec: generate a key pair, encrypt its private key as PKCS#8, issue
    a CA-signed certificate over the matching public key, persist the
    certificate row owned by a fresh user, then revoke it through
    :func:`certificate_service.revoke_certificate` (adding the ``revoked_
    certificates`` row). ``now`` is captured inside the validity window so the
    certificate is never *expired* at verification time — only revoked.
    """
    ca_service.bootstrap(_DB, _SETTINGS)
    ca_row = _DB.query(CertificateAuthority).first()
    assert ca_row is not None

    specs = [
        ("Alice RSA", "alice@example.example", True),
        ("Bob RSA", "bob@example.example", True),
        ("Carol EC", "carol@example.example", False),
    ]
    bundles: list[_SignerBundle] = []
    for name, email, is_rsa in specs:
        owner = _seed_user(_DB, email=email)
        private_key = (
            crypto_service.generate_rsa_key()
            if is_rsa
            else crypto_service.generate_ec_key()
        )
        encrypted = crypto_service.encrypt_private_key(private_key, _KEY_PASSWORD)
        issued = ca_service.issue_certificate(
            _DB,
            identity_name=name,
            identity_email=email,
            public_key=private_key.public_key(),
            settings=_SETTINGS,
        )
        cert = Certificate(
            user_id=owner.id,
            ca_id=ca_row.id,
            serial_number=issued.serial_number,
            subject=issued.subject,
            issuer=issued.issuer,
            public_key_pem=crypto_service.public_key_to_pem(
                private_key.public_key()
            ).decode("ascii"),
            cert_pem=issued.cert_pem,
            signature_algorithm=issued.signature_algorithm,
            issued_at=issued.issued_at,
            expires_at=issued.expires_at,
        )
        _DB.add(cert)
        _DB.commit()
        _DB.refresh(cert)

        # Revoke through the production path: inserts the revoked_certificates
        # row that is_revoked / verify_document query by serial.
        result = certificate_service.revoke_certificate(_DB, owner, cert.id)
        assert result.newly_revoked is True
        assert certificate_service.is_revoked(_DB, cert.serial_number) is True

        # An instant comfortably inside the validity window so not_expired holds.
        now = issued.issued_at + (issued.expires_at - issued.issued_at) / 2
        bundles.append(
            _SignerBundle(
                encrypted_key_pem=encrypted,
                cert_pem=issued.cert_pem,
                now=now.astimezone(timezone.utc)
                if now.tzinfo is not None
                else now.replace(tzinfo=timezone.utc),
            )
        )
    return bundles


_SIGNER_POOL = _build_signer_pool()
_signer_indexes = st.integers(min_value=0, max_value=len(_SIGNER_POOL) - 1)

# Base documents: arbitrary binary payloads including the empty document. The
# signature is over raw bytes, so no PDF structure is required (Property 19's
# concern). Kept small so sign + verify stays fast.
_documents = st.binary(min_size=0, max_size=256)

_PBT = settings(
    max_examples=150,
    deadline=None,
    suppress_health_check=[
        HealthCheck.too_slow,
        HealthCheck.data_too_large,
    ],
)


# --- Property 23 -------------------------------------------------------------


@_PBT
@given(document=_documents, signer_index=_signer_indexes)
def test_revoked_certificate_reports_certificado_revocado(
    document: bytes, signer_index: int
) -> None:
    """A document signed by a revoked (but trusted, in-date) cert verifies REVOCADO.

    Sign ``document`` with a trusted, in-date, matching certificate whose serial
    is in the CRL, then verify the unmodified document with ``now`` inside the
    validity window. Because only the CRL-membership check can flip, the overall
    label must be ``CERTIFICADO REVOCADO`` with ``not_revoked`` false, while
    ``signature_valid`` stays true (R12.9).

    Validates: Requirements 12.7
    """
    bundle = _SIGNER_POOL[signer_index]
    result = sign_document(
        document, bundle.encrypted_key_pem, _KEY_PASSWORD, bundle.cert_pem
    )

    verdict = verify_document(
        _DB,
        document,
        result.envelope,
        bundle.cert_pem,
        now=bundle.now,
        settings=_SETTINGS,
    )

    assert verdict.overall_label == LABEL_REVOKED
    assert verdict.checks[CHECK_NOT_REVOKED] is False
    assert verdict.checks[CHECK_SIGNATURE_VALID] is True
    assert verdict.signature_valid is True


# --- Unit tests: concrete anchors -------------------------------------------


def test_non_revoked_baseline_is_valid() -> None:
    """Guard against a vacuous property: a *non-revoked* signer verifies VÁLIDA.

    Issues and persists a fresh certificate that is **not** revoked, signs a
    document, and confirms the same setup (minus revocation) yields
    ``FIRMA VÁLIDA``. This proves the revoked result above is caused by the CRL
    entry and not by some unrelated failing check.
    """
    ca_row = _DB.query(CertificateAuthority).first()
    assert ca_row is not None
    owner = _seed_user(_DB, email="dave-valid@example.example")
    private_key = crypto_service.generate_ec_key()
    encrypted = crypto_service.encrypt_private_key(private_key, _KEY_PASSWORD)
    issued = ca_service.issue_certificate(
        _DB,
        identity_name="Dave EC",
        identity_email="dave-valid@example.example",
        public_key=private_key.public_key(),
        settings=_SETTINGS,
    )
    cert = Certificate(
        user_id=owner.id,
        ca_id=ca_row.id,
        serial_number=issued.serial_number,
        subject=issued.subject,
        issuer=issued.issuer,
        public_key_pem=crypto_service.public_key_to_pem(
            private_key.public_key()
        ).decode("ascii"),
        cert_pem=issued.cert_pem,
        signature_algorithm=issued.signature_algorithm,
        issued_at=issued.issued_at,
        expires_at=issued.expires_at,
    )
    _DB.add(cert)
    _DB.commit()

    document = b"%PDF-1.7\nnot revoked\n"
    result = sign_document(document, encrypted, _KEY_PASSWORD, issued.cert_pem)
    now = issued.issued_at + (issued.expires_at - issued.issued_at) / 2
    verdict = verify_document(
        _DB, document, result.envelope, issued.cert_pem, now=now, settings=_SETTINGS
    )
    assert verdict.overall_label == LABEL_VALID
    assert verdict.checks[CHECK_NOT_REVOKED] is True


def test_revoked_rsa_signer_reports_revocado() -> None:
    """A concrete revoked RSA signer reports CERTIFICADO REVOCADO (R12.7)."""
    bundle = _SIGNER_POOL[0]  # Alice RSA, revoked
    document = b"%PDF-1.7\nrevoked rsa\n"
    result = sign_document(
        document, bundle.encrypted_key_pem, _KEY_PASSWORD, bundle.cert_pem
    )
    verdict = verify_document(
        _DB,
        document,
        result.envelope,
        bundle.cert_pem,
        now=bundle.now,
        settings=_SETTINGS,
    )
    assert verdict.overall_label == LABEL_REVOKED
    assert verdict.signature_valid is True


def test_revoked_ec_signer_reports_revocado() -> None:
    """A concrete revoked EC signer reports CERTIFICADO REVOCADO (R12.7)."""
    bundle = _SIGNER_POOL[-1]  # Carol EC, revoked
    document = b"%PDF-1.7\nrevoked ec\n"
    result = sign_document(
        document, bundle.encrypted_key_pem, _KEY_PASSWORD, bundle.cert_pem
    )
    verdict = verify_document(
        _DB,
        document,
        result.envelope,
        bundle.cert_pem,
        now=bundle.now,
        settings=_SETTINGS,
    )
    assert verdict.overall_label == LABEL_REVOKED
    assert verdict.checks[CHECK_NOT_REVOKED] is False
