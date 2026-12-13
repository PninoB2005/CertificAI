"""Property 17 — Sign/verify round trip.

For every document bytes, key pair, and matching certificate, verifying the
signature produced by :func:`app.services.signing_service.sign_document` over the
*same* bytes returns a valid-signature result.

Validates: Requirements 11.1, 12.1, 12.3

What the round trip exercises
-----------------------------
``sign_document`` decrypts the supplied encrypted PKCS#8 key, asserts it matches
the certificate's public key, computes the SHA-256 digest, and emits a detached
``.sig`` envelope (R11.1). Verification mirrors what VerificationService will do
for the signature leg (R12.1/R12.3): extract the public key from the signer's
certificate, recompute the digest, and verify the raw signature from the
envelope against the original PDF bytes with ``CryptoService.verify``. The
property asserts that this always succeeds — the signature verifies, and the
envelope's recorded ``document_sha256`` equals the recomputed digest — across a
mix of RSA and EC keys.

Test setup
----------
Key-pair + certificate generation (RSA-2048 dominates) is the expensive part, so
a small module-level pool of pre-built signer bundles (encrypted key + matching
certificate, mixing RSA and EC) is created once and Hypothesis only picks *which*
bundle and *which* document bytes to sign. A fresh in-memory SQLite CA issues the
certificates. The deadline is disabled and slow/large-data health checks are
suppressed; the property still runs >=100 examples.
"""

from __future__ import annotations

import tempfile
from dataclasses import dataclass
from pathlib import Path

from cryptography import x509
from hypothesis import HealthCheck, given, settings
from hypothesis import strategies as st
from sqlalchemy import create_engine
from sqlalchemy.orm import Session, sessionmaker
from sqlalchemy.pool import StaticPool

from app.core.config import Settings
from app.models import Base
from app.services import ca_service, crypto_service
from app.services.signing_service import (
    ALGORITHM_ECDSA,
    ALGORITHM_RSA_PSS,
    SignResult,
    parse_envelope,
    sign_document,
)

_TEST_JWT_SECRET = "sign-verify-round-trip-secret"
_CA_NAME = "CertificAI Root CA"
_CA_PASSPHRASE = "Str0ng-CA-Pass!"
_KEY_PASSWORD = "S1gn-Key-P@ss!"


def _make_session() -> Session:
    """Create a fresh in-memory SQLite session with the full schema."""
    engine = create_engine(
        "sqlite://",
        connect_args={"check_same_thread": False},
        poolclass=StaticPool,
    )
    Base.metadata.create_all(engine)
    return sessionmaker(bind=engine, autoflush=False, expire_on_commit=False)()


def _make_settings(ca_key_path: str) -> Settings:
    return Settings(
        _env_file=None,
        JWT_SECRET=_TEST_JWT_SECRET,
        CA_KEY_PASSPHRASE=_CA_PASSPHRASE,
        CA_KEY_PATH=ca_key_path,
        CA_NAME=_CA_NAME,
    )


@dataclass(frozen=True)
class _SignerBundle:
    """A ready-to-use signer: encrypted key + its matching certificate."""

    encrypted_key_pem: bytes
    cert_pem: str
    is_rsa: bool


def _build_signer_pool() -> list[_SignerBundle]:
    """Pre-build a small pool of signer bundles (mix of RSA and EC).

    Each bundle generates a key pair, encrypts the private key as PKCS#8 under a
    fixed test password, and issues a CA-signed certificate over the matching
    public key. Built once at import time so the per-example cost is just a
    decrypt + sign + verify rather than key generation + issuance.
    """
    bundles: list[_SignerBundle] = []
    with tempfile.TemporaryDirectory() as tmp:
        settings = _make_settings(str(Path(tmp) / "ca_key.pem"))
        db = _make_session()
        try:
            ca_service.bootstrap(db, settings)
            specs = [
                ("Alice RSA", "alice@example.example", True),
                ("Bob RSA", "bob@example.example", True),
                ("Carol EC", "carol@example.example", False),
                ("Dave EC", "dave@example.example", False),
            ]
            for name, email, is_rsa in specs:
                private_key = (
                    crypto_service.generate_rsa_key()
                    if is_rsa
                    else crypto_service.generate_ec_key()
                )
                encrypted = crypto_service.encrypt_private_key(
                    private_key, _KEY_PASSWORD
                )
                issued = ca_service.issue_certificate(
                    db,
                    identity_name=name,
                    identity_email=email,
                    public_key=private_key.public_key(),
                    settings=settings,
                )
                bundles.append(
                    _SignerBundle(
                        encrypted_key_pem=encrypted,
                        cert_pem=issued.cert_pem,
                        is_rsa=is_rsa,
                    )
                )
        finally:
            db.close()
    return bundles


_SIGNER_POOL = _build_signer_pool()
_signer_indexes = st.integers(min_value=0, max_value=len(_SIGNER_POOL) - 1)

# Document bytes: arbitrary binary payloads, including the empty document. The
# signing contract is over raw bytes, so no PDF structure is required here (the
# PDF *upload* shape is Property 19's concern, not the signature round trip).
_documents = st.binary(min_size=0, max_size=512)

_PBT = settings(
    max_examples=150,
    deadline=None,
    suppress_health_check=[
        HealthCheck.too_slow,
        HealthCheck.data_too_large,
    ],
)


def _verify_round_trip(result: SignResult, pdf_bytes: bytes) -> bool:
    """Recompute digest + verify the envelope signature over ``pdf_bytes``.

    Mirrors the signature leg VerificationService performs: parse the ``.sig``,
    load the signer certificate, extract its public key, and verify the raw
    signature against the *same* document bytes with ``CryptoService.verify``.
    """
    envelope = parse_envelope(result.sig_bytes)
    certificate = x509.load_pem_x509_certificate(
        result.certificate_pem.encode("ascii")
    )
    public_key = certificate.public_key()
    # The envelope's recorded digest matches a fresh digest of the same bytes.
    digest_ok = envelope.document_sha256 == crypto_service.sha256_digest(
        pdf_bytes
    ).hex()
    signature_ok = crypto_service.verify(
        public_key, envelope.signature_bytes(), pdf_bytes
    )
    return digest_ok and signature_ok


# --- Property 17 -------------------------------------------------------------


@_PBT
@given(document=_documents, signer_index=_signer_indexes)
def test_sign_then_verify_same_bytes_is_valid(
    document: bytes, signer_index: int
) -> None:
    """Signing then verifying over the same bytes returns a valid result.

    For arbitrary document bytes and a matching key/certificate pair, the
    signature produced by ``sign_document`` verifies against the certificate's
    public key over the identical bytes, and the envelope's digest matches the
    recomputed digest.

    Validates: Requirements 11.1, 12.1, 12.3
    """
    bundle = _SIGNER_POOL[signer_index]
    result = sign_document(
        document, bundle.encrypted_key_pem, _KEY_PASSWORD, bundle.cert_pem
    )

    # The round trip verifies: signature valid over the same bytes + digest matches.
    assert _verify_round_trip(result, document) is True

    # The envelope's algorithm label reflects the key type (R11.1).
    expected_algorithm = ALGORITHM_RSA_PSS if bundle.is_rsa else ALGORITHM_ECDSA
    assert result.envelope.algorithm == expected_algorithm
    assert result.envelope.digest_algorithm == "SHA-256"

    # Detached: the original PDF is returned unchanged, never the private key.
    assert result.pdf_bytes == document
    assert not hasattr(result, "private_key")


# --- Unit tests: concrete examples -------------------------------------------


def test_sign_rsa_concrete_round_trip() -> None:
    """A concrete RSA signing round trip verifies (R11.1, R12.1)."""
    bundle = next(b for b in _SIGNER_POOL if b.is_rsa)
    document = b"%PDF-1.7\nconcrete rsa document\n"
    result = sign_document(
        document, bundle.encrypted_key_pem, _KEY_PASSWORD, bundle.cert_pem
    )
    assert _verify_round_trip(result, document) is True
    assert result.envelope.algorithm == ALGORITHM_RSA_PSS


def test_sign_ec_concrete_round_trip() -> None:
    """A concrete EC signing round trip verifies (R11.1, R12.1)."""
    bundle = next(b for b in _SIGNER_POOL if not b.is_rsa)
    document = b"%PDF-1.7\nconcrete ec document\n"
    result = sign_document(
        document, bundle.encrypted_key_pem, _KEY_PASSWORD, bundle.cert_pem
    )
    assert _verify_round_trip(result, document) is True
    assert result.envelope.algorithm == ALGORITHM_ECDSA


def test_verifying_altered_bytes_fails() -> None:
    """Verifying the signature over *different* bytes must not pass.

    Guards against a vacuous round trip: the positive property only means
    something if a mismatched document fails to verify.
    """
    bundle = _SIGNER_POOL[0]
    document = b"%PDF-1.7\noriginal\n"
    result = sign_document(
        document, bundle.encrypted_key_pem, _KEY_PASSWORD, bundle.cert_pem
    )
    assert _verify_round_trip(result, document + b"tampered") is False


def test_sig_envelope_round_trips_through_json() -> None:
    """The ``.sig`` bytes parse back to an equal envelope (format is stable)."""
    bundle = _SIGNER_POOL[0]
    result = sign_document(
        b"%PDF-1.7\n", bundle.encrypted_key_pem, _KEY_PASSWORD, bundle.cert_pem
    )
    assert parse_envelope(result.sig_bytes) == result.envelope
