"""Property 24 — Untrusted issuer detection.

For every certificate signed by a CA *other than* the trusted root, verifying a
correctly-signed document reports the overall label ``CERTIFICADO NO CONFIABLE``.

Validates: Requirements 12.8

What the property exercises
---------------------------
R12.8 isolates the trust-chain leg: trust validation must fail (and the overall
label collapse to ``CERTIFICADO NO CONFIABLE``) precisely when the signer's
certificate was not issued by *our* Root CA — regardless of how good the
signature itself is. To keep the property about trust and nothing else, every
other check is arranged to pass:

* **digest matches** — we verify the *same* bytes that were signed, so the
  recomputed SHA-256 equals the envelope's digest (``digest_match`` True);
* **signature is mathematically valid** — the document is signed with the
  private key matching the foreign leaf certificate's public key, so
  ``CryptoService.verify`` succeeds (``signature_valid`` True). This also pins
  R12.9: signature validity is reported independently of trust;
* **in date / not revoked** — the foreign leaf is freshly issued (so within its
  validity window) and its serial is absent from *our* CRL.

The only check that can fail is ``trusted``: the leaf chains to a *foreign* root
that ``verify_document`` never sees. By the service's precedence (tamper >
invalid signature > untrusted > revoked > expired > valid) the overall label is
therefore ``CERTIFICADO NO CONFIABLE``.

Why a second, independent CA
----------------------------
``verify_document`` reads the trusted root from the *system* db/settings passed
to it (``ca_service.root_certificate_pem``). We build a completely separate CA —
its own in-memory database, its own encrypted key file in its own temp dir, its
own ``Settings`` — and issue the signer certificates from *that* CA. The system
CA used during verification is a different bootstrap with a different root key,
so ``certificate.verify_directly_issued_by(system_root)`` genuinely fails
(different issuer/subject name *and* a signature made by a different key). This
mirrors the real "signed by a CA other than the trusted root" condition rather
than faking an untrusted result.

Guard against vacuity
---------------------
A sanity unit test issues a signer from the *system* CA and confirms the very
same document/flow reports ``FIRMA VÁLIDA`` — so the untrusted result is caused
by the foreign issuer, not by some unrelated failure.

Test setup
----------
Key-pair + certificate generation (RSA-2048 dominates) is the expensive part, so
a module-level pool of foreign-CA-issued signer bundles (encrypted key + matching
foreign-CA certificate, mixing RSA and EC) and both CAs are built once. The two
CAs each use a persistent in-memory SQLite engine (kept referenced for the life
of the module) and a distinct temp key directory. Hypothesis then only picks
*which* signer and *which* document to sign. The deadline is disabled and
slow/large-data health checks suppressed; the property still runs >=100 examples.
"""

from __future__ import annotations

import tempfile
from dataclasses import dataclass
from pathlib import Path

from hypothesis import HealthCheck, given, settings
from hypothesis import strategies as st
from sqlalchemy import create_engine
from sqlalchemy.orm import Session, sessionmaker
from sqlalchemy.pool import StaticPool

from app.core.config import Settings
from app.models import Base
from app.services import ca_service, crypto_service
from app.services.signing_service import sign_document
from app.services.verification_service import (
    CHECK_DIGEST_MATCH,
    CHECK_NOT_EXPIRED,
    CHECK_NOT_REVOKED,
    CHECK_SIGNATURE_VALID,
    CHECK_TRUSTED,
    LABEL_UNTRUSTED,
    LABEL_VALID,
    verify_document,
)

_CA_PASSPHRASE = "Str0ng-CA-Pass!"
_KEY_PASSWORD = "S1gn-Key-P@ss!"


def _make_settings(ca_key_path: str, ca_name: str, jwt_secret: str) -> Settings:
    return Settings(
        _env_file=None,
        JWT_SECRET=jwt_secret,
        CA_KEY_PASSPHRASE=_CA_PASSPHRASE,
        CA_KEY_PATH=ca_key_path,
        CA_NAME=ca_name,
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
    """A signer: encrypted key + its matching certificate (plus RSA/EC flag)."""

    encrypted_key_pem: bytes
    cert_pem: str
    is_rsa: bool


# --- Two independent CAs ------------------------------------------------------
# The *system* CA is the trust anchor ``verify_document`` reads back. The
# *foreign* CA is a different root entirely (different key, different name, its
# own db + key file); certificates issued by it must verify as NO CONFIABLE
# against the system CA.
_TMPDIR = tempfile.TemporaryDirectory()
_SYSTEM_SETTINGS = _make_settings(
    str(Path(_TMPDIR.name) / "system_ca_key.pem"),
    "CertificAI Root CA",
    "untrusted-issuer-system-secret",
)
_FOREIGN_SETTINGS = _make_settings(
    str(Path(_TMPDIR.name) / "foreign_ca_key.pem"),
    "Rogue Foreign Root CA",
    "untrusted-issuer-foreign-secret",
)

_SYSTEM_ENGINE, _SYSTEM_DB = _make_engine_session()
_FOREIGN_ENGINE, _FOREIGN_DB = _make_engine_session()


def _issue_bundle(
    db: Session, settings: Settings, name: str, email: str, is_rsa: bool
) -> _SignerBundle:
    """Generate a key pair and issue a matching cert from ``db``'s CA."""
    private_key = (
        crypto_service.generate_rsa_key()
        if is_rsa
        else crypto_service.generate_ec_key()
    )
    encrypted = crypto_service.encrypt_private_key(private_key, _KEY_PASSWORD)
    issued = ca_service.issue_certificate(
        db,
        identity_name=name,
        identity_email=email,
        public_key=private_key.public_key(),
        settings=settings,
    )
    return _SignerBundle(
        encrypted_key_pem=encrypted, cert_pem=issued.cert_pem, is_rsa=is_rsa
    )


def _build_foreign_signer_pool() -> list[_SignerBundle]:
    """Pre-build signer bundles issued by the *foreign* CA (mix of RSA and EC).

    Built once so each example only pays for sign + verify, not key generation
    or issuance. These certificates chain to the foreign root, which the system
    verifier never trusts.
    """
    ca_service.bootstrap(_FOREIGN_DB, _FOREIGN_SETTINGS)
    specs = [
        ("Mallory RSA", "mallory@foreign.example", True),
        ("Trent RSA", "trent@foreign.example", True),
        ("Oscar EC", "oscar@foreign.example", False),
    ]
    return [
        _issue_bundle(_FOREIGN_DB, _FOREIGN_SETTINGS, name, email, is_rsa)
        for name, email, is_rsa in specs
    ]


# Bootstrap the system CA (the trusted root) and build the foreign-issued pool.
ca_service.bootstrap(_SYSTEM_DB, _SYSTEM_SETTINGS)
_FOREIGN_POOL = _build_foreign_signer_pool()
_signer_indexes = st.integers(min_value=0, max_value=len(_FOREIGN_POOL) - 1)

# Document bytes: arbitrary binary payloads, including the empty document. The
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


# --- Property 24 -------------------------------------------------------------


@_PBT
@given(document=_documents, signer_index=_signer_indexes)
def test_foreign_issued_certificate_reports_no_confiable(
    document: bytes, signer_index: int
) -> None:
    """A correctly-signed doc under a foreign-CA cert verifies as NO CONFIABLE.

    Sign ``document`` with a foreign-CA leaf's matching private key, then verify
    the identical bytes against the *system* CA. Every non-trust check passes
    (digest matches, signature mathematically valid, in date, not revoked), so
    the only failing check is ``trusted`` and the overall label must be
    ``CERTIFICADO NO CONFIABLE``. Signature validity stays True, independent of
    trust (R12.9).

    Validates: Requirements 12.8
    """
    bundle = _FOREIGN_POOL[signer_index]
    result = sign_document(
        document, bundle.encrypted_key_pem, _KEY_PASSWORD, bundle.cert_pem
    )

    verdict = verify_document(
        _SYSTEM_DB, document, result.envelope, bundle.cert_pem,
        settings=_SYSTEM_SETTINGS,
    )

    # The overall label is driven solely by the untrusted issuer.
    assert verdict.overall_label == LABEL_UNTRUSTED
    assert verdict.checks[CHECK_TRUSTED] is False
    # Every other check passes, isolating the trust leg (R12.8).
    assert verdict.checks[CHECK_DIGEST_MATCH] is True
    assert verdict.checks[CHECK_SIGNATURE_VALID] is True
    assert verdict.checks[CHECK_NOT_EXPIRED] is True
    assert verdict.checks[CHECK_NOT_REVOKED] is True
    # Signature validity is reported independently of trust (R12.9).
    assert verdict.signature_valid is True


# --- Unit tests: concrete anchors -------------------------------------------


def _system_signer(name: str, email: str, is_rsa: bool) -> _SignerBundle:
    """Issue a signer from the *trusted* system CA (for the vacuity guard)."""
    return _issue_bundle(_SYSTEM_DB, _SYSTEM_SETTINGS, name, email, is_rsa)


def test_system_issued_certificate_is_valid_sanity() -> None:
    """Guard against vacuity: a system-CA signer yields FIRMA VÁLIDA.

    The untrusted result above is only meaningful if the *same* sign/verify flow
    with a trusted (system-CA-issued) certificate reports ``FIRMA VÁLIDA``. This
    isolates the foreign issuer as the cause of ``CERTIFICADO NO CONFIABLE``.
    """
    bundle = _system_signer("Alice RSA", "alice@system.example", True)
    document = b"%PDF-1.7\ntrusted document\n"
    result = sign_document(
        document, bundle.encrypted_key_pem, _KEY_PASSWORD, bundle.cert_pem
    )
    verdict = verify_document(
        _SYSTEM_DB, document, result.envelope, bundle.cert_pem,
        settings=_SYSTEM_SETTINGS,
    )
    assert verdict.overall_label == LABEL_VALID
    assert verdict.checks[CHECK_TRUSTED] is True


def test_foreign_rsa_concrete_no_confiable() -> None:
    """A concrete RSA foreign-CA signer reports CERTIFICADO NO CONFIABLE (R12.8)."""
    bundle = next(b for b in _FOREIGN_POOL if b.is_rsa)
    document = b"%PDF-1.7\nforeign rsa document\n"
    result = sign_document(
        document, bundle.encrypted_key_pem, _KEY_PASSWORD, bundle.cert_pem
    )
    verdict = verify_document(
        _SYSTEM_DB, document, result.envelope, bundle.cert_pem,
        settings=_SYSTEM_SETTINGS,
    )
    assert verdict.overall_label == LABEL_UNTRUSTED
    assert verdict.checks[CHECK_TRUSTED] is False
    assert verdict.signature_valid is True


def test_foreign_ec_concrete_no_confiable() -> None:
    """A concrete EC foreign-CA signer reports CERTIFICADO NO CONFIABLE (R12.8)."""
    bundle = next(b for b in _FOREIGN_POOL if not b.is_rsa)
    document = b"%PDF-1.7\nforeign ec document\n"
    result = sign_document(
        document, bundle.encrypted_key_pem, _KEY_PASSWORD, bundle.cert_pem
    )
    verdict = verify_document(
        _SYSTEM_DB, document, result.envelope, bundle.cert_pem,
        settings=_SYSTEM_SETTINGS,
    )
    assert verdict.overall_label == LABEL_UNTRUSTED
    assert verdict.checks[CHECK_TRUSTED] is False
    assert verdict.signature_valid is True
