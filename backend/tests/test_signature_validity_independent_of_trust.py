"""Property 25 — Signature validity is independent of trust status.

For every mathematically valid signature (the signer's key matches its
CA-issued certificate and the signed digest matches the document) on a
certificate that is **expired** or **revoked**, two things hold together:

* the signature-check result is "valid signature" —
  :attr:`VerificationResult.signature_valid` is ``True`` and
  ``checks["signature_valid"]`` is ``True`` (R12.1, R12.9); while
* the overall trust label is the corresponding *untrusted* label —
  ``CERTIFICADO VENCIDO`` for an expired certificate (R12.6) and
  ``CERTIFICADO REVOCADO`` for a revoked one (R12.7).

Validates: Requirements 12.9

Why this isolates independence
------------------------------
R12.9 says the mathematical signature result is reported separately from trust:
a trust failure (expiry or revocation) must never flip the ``signature_valid``
flag to ``False``. The property drives real signatures that *are* valid and
then forces exactly one trust check to fail, asserting the signature flag stays
``True`` while the overall label moves to the untrusted label. If the
implementation conflated "not trusted" with "bad signature", either the flag
would flip (caught by the ``signature_valid is True`` assertion) or the label
would collapse to ``FIRMA INVÁLIDA`` (caught by the label assertion), so the
test fails loudly in both failure modes.

Two scenarios, two label outcomes
----------------------------------
Both scenarios keep the digest matching and the signature mathematically valid,
and change only one trust input:

* **expired** — the certificate is trusted and not revoked, but verification is
  run with ``now`` set *after* the certificate's ``expires_at``. Only the
  validity-window check flips, so the label is ``CERTIFICADO VENCIDO``.
* **revoked** — the certificate is trusted and in-date, but its serial is in
  the CRL (a persisted ``certificates`` row plus a ``revoked_certificates``
  row). Only the revocation check flips, so the label is
  ``CERTIFICADO REVOCADO``.

Test setup
----------
Key-pair generation and issuance dominate runtime, so a single shared in-memory
SQLite CA and two small module-level signer pools (mixing RSA and EC) are built
once. The pools are kept *disjoint* on purpose: the expired pool is never
revoked, and the revoked pool's serials are inserted into the CRL at build time
— if a single pool were shared, the revoked serials would also flip the
revocation check for the "expired" scenario and, by precedence (revoked beats
expired), wrongly steal the ``CERTIFICADO REVOCADO`` label. Hypothesis then only
chooses which signer and which document to sign. The deadline is disabled and
slow/large health checks suppressed; the property runs >=100 examples.
"""

from __future__ import annotations

import tempfile
from dataclasses import dataclass
from datetime import timedelta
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
from app.models.revoked_certificate import RevokedCertificate
from app.models.role import Role
from app.models.user import User
from app.services import ca_service, crypto_service
from app.services.signing_service import sign_document
from app.services.verification_service import (
    CHECK_NOT_EXPIRED,
    CHECK_NOT_REVOKED,
    CHECK_SIGNATURE_VALID,
    LABEL_EXPIRED,
    LABEL_REVOKED,
    LABEL_VALID,
    verify_document,
)

_TEST_JWT_SECRET = "prop25-signature-independence-secret"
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
    """A trusted signer: encrypted key, its cert, and the cert's lifetime.

    ``expires_at`` is captured so the expired scenario can set ``now`` past it,
    and ``serial`` so the revoked scenario can assert the correct serial landed
    in the CRL.
    """

    encrypted_key_pem: bytes
    cert_pem: str
    serial: str
    expires_at: object  # datetime, aware UTC


# A single CA/session shared by both pools and every verification call: the
# certificates must be issued by the same root that ``verify_document`` reads
# back through ``ca_service.root_certificate_pem`` for them to be trusted.
_TMPDIR = tempfile.TemporaryDirectory()
_SETTINGS = _make_settings(str(Path(_TMPDIR.name) / "ca_key.pem"))
_ENGINE, _DB = _make_engine_session()


def _seed_user(email: str, role_name: str) -> User:
    """Create (or reuse) a role and a user with that role in the shared DB."""
    role = _DB.query(Role).filter(Role.name == role_name).first()
    if role is None:
        role = Role(name=role_name)
        _DB.add(role)
        _DB.flush()
    user = User(email=email, name="Holder", password_hash="x", role_id=role.id)
    _DB.add(user)
    _DB.commit()
    _DB.refresh(user)
    return user


def _issue_bundle(name: str, email: str, is_rsa: bool) -> tuple[_SignerBundle, object]:
    """Generate a key, issue a trusted cert, and return the bundle + public key.

    The public key is returned so the caller can persist a ``certificates`` row
    (needed for the revoked scenario's foreign key).
    """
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
    bundle = _SignerBundle(
        encrypted_key_pem=encrypted,
        cert_pem=issued.cert_pem,
        serial=issued.serial_number,
        expires_at=issued.expires_at,
    )
    return bundle, private_key.public_key()


def _build_pools() -> tuple[list[_SignerBundle], list[_SignerBundle]]:
    """Build two disjoint trusted signer pools: never-revoked and revoked.

    Both pools are issued under the same bootstrapped CA so they are trusted.
    The revoked pool additionally gets a persisted ``certificates`` row and a
    ``revoked_certificates`` row by serial, so ``verify_document`` sees their
    serials in the CRL. The pools share no serials, so the expired pool's
    revocation check never flips.
    """
    ca_service.bootstrap(_DB, _SETTINGS)
    ca_row = _DB.query(CertificateAuthority).first()
    assert ca_row is not None
    owner = _seed_user("holder@example.example", "user")

    expired_specs = [
        ("Expired Alice RSA", "exp-alice@example.example", True),
        ("Expired Carol EC", "exp-carol@example.example", False),
    ]
    revoked_specs = [
        ("Revoked Bob RSA", "rev-bob@example.example", True),
        ("Revoked Dave EC", "rev-dave@example.example", False),
    ]

    expired_pool: list[_SignerBundle] = []
    for name, email, is_rsa in expired_specs:
        bundle, _ = _issue_bundle(name, email, is_rsa)
        expired_pool.append(bundle)

    revoked_pool: list[_SignerBundle] = []
    for name, email, is_rsa in revoked_specs:
        bundle, public_key = _issue_bundle(name, email, is_rsa)
        # Persist the certificate row so the CRL foreign key is satisfiable.
        cert = Certificate(
            user_id=owner.id,
            ca_id=ca_row.id,
            serial_number=bundle.serial,
            subject=f"CN={name}",
            issuer=_CA_NAME,
            public_key_pem=crypto_service.public_key_to_pem(public_key).decode(
                "ascii"
            ),
            cert_pem=bundle.cert_pem,
            signature_algorithm="sha256",
            issued_at=bundle.expires_at - timedelta(days=1),
            expires_at=bundle.expires_at,
        )
        _DB.add(cert)
        _DB.flush()
        _DB.add(
            RevokedCertificate(
                certificate_id=cert.id,
                serial_number=bundle.serial,
                reason="prop25",
            )
        )
        _DB.commit()
        revoked_pool.append(bundle)

    return expired_pool, revoked_pool


_EXPIRED_POOL, _REVOKED_POOL = _build_pools()
_expired_indexes = st.integers(min_value=0, max_value=len(_EXPIRED_POOL) - 1)
_revoked_indexes = st.integers(min_value=0, max_value=len(_REVOKED_POOL) - 1)

# Document bytes: arbitrary binary payloads including the empty document. The
# signature is over raw bytes, so no PDF structure is required here.
_documents = st.binary(min_size=0, max_size=256)

_PBT = settings(
    max_examples=150,
    deadline=None,
    suppress_health_check=[
        HealthCheck.too_slow,
        HealthCheck.data_too_large,
    ],
)


# --- Property 25 -------------------------------------------------------------


@_PBT
@given(document=_documents, signer_index=_expired_indexes)
def test_expired_signature_valid_but_label_vencido(
    document: bytes, signer_index: int
) -> None:
    """Valid signature on an expired cert: signature_valid True, label VENCIDO.

    Sign with a trusted, non-revoked, matching certificate (so the signature is
    mathematically valid and the digest matches), then verify with ``now`` set
    well past the certificate's expiry. Only the validity-window check flips, so
    the signature-valid flag and its check stay ``True`` (R12.9) while the
    overall label is ``CERTIFICADO VENCIDO`` (R12.6).

    Validates: Requirements 12.9
    """
    bundle = _EXPIRED_POOL[signer_index]
    result = sign_document(
        document, bundle.encrypted_key_pem, _KEY_PASSWORD, bundle.cert_pem
    )
    now = bundle.expires_at + timedelta(days=1)

    verdict = verify_document(
        _DB, document, result.envelope, bundle.cert_pem, now=now, settings=_SETTINGS
    )

    # Signature-check result is independent of the trust outcome (R12.9).
    assert verdict.signature_valid is True
    assert verdict.checks[CHECK_SIGNATURE_VALID] is True
    # The single trust failure is expiry, so the label is the expired label.
    assert verdict.checks[CHECK_NOT_EXPIRED] is False
    assert verdict.overall_label == LABEL_EXPIRED


@_PBT
@given(document=_documents, signer_index=_revoked_indexes)
def test_revoked_signature_valid_but_label_revocado(
    document: bytes, signer_index: int
) -> None:
    """Valid signature on a revoked cert: signature_valid True, label REVOCADO.

    Sign with a trusted, in-date, matching certificate whose serial is in the
    CRL. Only the revocation check flips, so the signature-valid flag and its
    check stay ``True`` (R12.9) while the overall label is
    ``CERTIFICADO REVOCADO`` (R12.7). ``now`` is kept within the validity window
    so expiry cannot also flip.

    Validates: Requirements 12.9
    """
    bundle = _REVOKED_POOL[signer_index]
    result = sign_document(
        document, bundle.encrypted_key_pem, _KEY_PASSWORD, bundle.cert_pem
    )
    now = bundle.expires_at - timedelta(days=1)  # safely in-date

    verdict = verify_document(
        _DB, document, result.envelope, bundle.cert_pem, now=now, settings=_SETTINGS
    )

    # Signature-check result is independent of the trust outcome (R12.9).
    assert verdict.signature_valid is True
    assert verdict.checks[CHECK_SIGNATURE_VALID] is True
    # The single trust failure is revocation, so the label is the revoked label.
    assert verdict.checks[CHECK_NOT_REVOKED] is False
    assert verdict.overall_label == LABEL_REVOKED


# --- Unit tests: concrete anchors -------------------------------------------


def test_baseline_in_date_non_revoked_is_valid() -> None:
    """Guard against vacuity: the same expired-pool signer verifies as valid.

    With ``now`` inside the validity window and no revocation, the signature is
    both valid and trusted, so the overall label is ``FIRMA VÁLIDA``. This shows
    the two property scenarios flip the label only because of expiry/revocation,
    not because the signature was never valid.
    """
    bundle = _EXPIRED_POOL[0]
    document = b"%PDF-1.7\nbaseline valid\n"
    result = sign_document(
        document, bundle.encrypted_key_pem, _KEY_PASSWORD, bundle.cert_pem
    )
    now = bundle.expires_at - timedelta(days=1)
    verdict = verify_document(
        _DB, document, result.envelope, bundle.cert_pem, now=now, settings=_SETTINGS
    )
    assert verdict.signature_valid is True
    assert verdict.overall_label == LABEL_VALID


def test_expired_concrete_keeps_signature_valid() -> None:
    """A concrete expired verification: valid signature, VENCIDO label (R12.9)."""
    bundle = _EXPIRED_POOL[-1]  # EC signer
    document = b"%PDF-1.7\nexpired concrete\n"
    result = sign_document(
        document, bundle.encrypted_key_pem, _KEY_PASSWORD, bundle.cert_pem
    )
    now = bundle.expires_at + timedelta(days=365)
    verdict = verify_document(
        _DB, document, result.envelope, bundle.cert_pem, now=now, settings=_SETTINGS
    )
    assert verdict.signature_valid is True
    assert verdict.checks[CHECK_SIGNATURE_VALID] is True
    assert verdict.overall_label == LABEL_EXPIRED


def test_revoked_concrete_keeps_signature_valid() -> None:
    """A concrete revoked verification: valid signature, REVOCADO label (R12.9)."""
    bundle = _REVOKED_POOL[0]  # RSA signer
    document = b"%PDF-1.7\nrevoked concrete\n"
    result = sign_document(
        document, bundle.encrypted_key_pem, _KEY_PASSWORD, bundle.cert_pem
    )
    now = bundle.expires_at - timedelta(days=1)
    verdict = verify_document(
        _DB, document, result.envelope, bundle.cert_pem, now=now, settings=_SETTINGS
    )
    assert verdict.signature_valid is True
    assert verdict.checks[CHECK_SIGNATURE_VALID] is True
    assert verdict.overall_label == LABEL_REVOKED
