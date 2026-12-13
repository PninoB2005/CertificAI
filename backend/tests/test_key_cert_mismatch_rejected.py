"""Property 18 — Key-certificate mismatch is rejected.

For every pair where the private key's public key differs from the selected
certificate's public key, :func:`app.services.signing_service.sign_document`
aborts without producing a signature.

Validates: Requirements 11.3

What the property exercises
---------------------------
``sign_document`` decrypts the supplied encrypted PKCS#8 key (R11.2), then —
before computing any digest or signature — asserts the decrypted key's public
key matches the signer certificate's public key via
:func:`crypto_service.public_keys_match` (R11.3). This property pairs a key from
key pair *A* with a certificate issued for a *different* key pair *B*; the two
public keys differ, so signing must abort by raising
``SigningError(code="key_cert_mismatch")`` and must *not* return a
:class:`SignResult`.

Because the decrypt step runs first, the supplied password must be *correct* so
the abort is attributable to the mismatch (R11.3) and not to a decrypt failure
(R11.2, code ``"key_decrypt_failed"``). Every bundle is encrypted and decrypted
with the same fixed test password, so the only thing varied across a mismatched
pair is the identity of the public key.

Test setup
----------
Key-pair + certificate generation (RSA-2048 dominates) is the expensive part, so
a small module-level pool of pre-built bundles (encrypted key + its *matching*
certificate, mixing RSA and EC) is created once. Hypothesis then picks an
ordered pair of *distinct* bundle indexes ``(i, j)`` and signs with bundle ``i``'s
key against bundle ``j``'s certificate. A fresh in-memory SQLite CA issues the
certificates. The deadline is disabled and slow/large-data health checks are
suppressed; the property still runs >=100 examples.

Non-vacuity
-----------
The matching case (a key signed against its own certificate) is confirmed to
still succeed, so the rejection property is not vacuously true — mismatch is
rejected *and* a genuine match is accepted.
"""

from __future__ import annotations

import tempfile
from dataclasses import dataclass
from pathlib import Path

import pytest
from hypothesis import HealthCheck, assume, given, settings
from hypothesis import strategies as st
from sqlalchemy import create_engine
from sqlalchemy.orm import Session, sessionmaker
from sqlalchemy.pool import StaticPool

from app.core.config import Settings
from app.models import Base
from app.services import ca_service, crypto_service
from app.services.signing_service import (
    SignResult,
    SigningError,
    sign_document,
)

_TEST_JWT_SECRET = "key-cert-mismatch-secret"
_CA_NAME = "CertificAI Root CA"
_CA_PASSPHRASE = "Str0ng-CA-Pass!"
_KEY_PASSWORD = "S1gn-Key-P@ss!"

# A short, well-formed PDF-ish payload. Content is irrelevant: the mismatch is
# detected before any digest/signature work, so signing must abort regardless.
_DOCUMENT = b"%PDF-1.7\nkey-cert mismatch document\n"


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
class _Bundle:
    """A key pair encrypted under the test password + its matching certificate.

    ``encrypted_key_pem`` decrypts (with ``_KEY_PASSWORD``) to a private key
    whose public key is exactly the one embedded in ``cert_pem``. Pairing one
    bundle's key with a *different* bundle's certificate is the mismatch the
    property drives.
    """

    encrypted_key_pem: bytes
    cert_pem: str
    is_rsa: bool


def _build_bundle_pool() -> list[_Bundle]:
    """Pre-build a pool of distinct key-pairs + their matching certificates.

    Each bundle holds a *distinct* key pair (two RSA, two EC — all freshly
    generated, so no two share a public key) and a CA-issued certificate over
    that pair's public key. Built once at import time so the per-example cost is
    just a decrypt + public-key comparison rather than key generation.
    """
    bundles: list[_Bundle] = []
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
                    _Bundle(
                        encrypted_key_pem=encrypted,
                        cert_pem=issued.cert_pem,
                        is_rsa=is_rsa,
                    )
                )
        finally:
            db.close()
    return bundles


_BUNDLE_POOL = _build_bundle_pool()
_indexes = st.integers(min_value=0, max_value=len(_BUNDLE_POOL) - 1)

_PBT = settings(
    max_examples=150,
    deadline=None,
    suppress_health_check=[
        HealthCheck.too_slow,
        HealthCheck.data_too_large,
    ],
)


def _public_keys_differ(left: _Bundle, right: _Bundle) -> bool:
    """True iff the two bundles embed distinct certificate public keys.

    Guards the property's precondition: a "mismatch" only means something if the
    two certificates really carry different public keys. Distinct key pairs make
    this true by construction, but asserting it keeps the test honest.
    """
    left_cert = crypto_service.load_certificate_pem(left.cert_pem.encode("ascii"))
    right_cert = crypto_service.load_certificate_pem(
        right.cert_pem.encode("ascii")
    )
    return not crypto_service.public_keys_match(
        left_cert.public_key(), right_cert.public_key()
    )


# --- Property 18 -------------------------------------------------------------


@_PBT
@given(key_index=_indexes, cert_index=_indexes)
def test_key_cert_mismatch_aborts_without_signature(
    key_index: int, cert_index: int
) -> None:
    """A key paired with a non-matching certificate aborts signing (R11.3).

    For every ordered pair of distinct bundles, signing ``key_index``'s private
    key against ``cert_index``'s certificate raises
    ``SigningError(code="key_cert_mismatch")`` and produces no
    :class:`SignResult`. The correct key password is used so the abort is
    attributable to the key/cert mismatch, not a decrypt failure.

    Validates: Requirements 11.3
    """
    assume(key_index != cert_index)
    key_bundle = _BUNDLE_POOL[key_index]
    cert_bundle = _BUNDLE_POOL[cert_index]
    # Precondition: the two certificates carry different public keys.
    assert _public_keys_differ(key_bundle, cert_bundle)

    with pytest.raises(SigningError) as exc_info:
        sign_document(
            _DOCUMENT,
            key_bundle.encrypted_key_pem,
            _KEY_PASSWORD,
            cert_bundle.cert_pem,
        )

    # Aborted for the right reason: key <-> cert mismatch, not a decrypt failure.
    assert exc_info.value.code == "key_cert_mismatch"
    # No signature/SignResult was produced (the exception carries no result).
    assert not isinstance(exc_info.value, SignResult)


# --- Non-vacuity: the matching case still succeeds ---------------------------


@_PBT
@given(index=_indexes)
def test_matching_key_cert_still_succeeds(index: int) -> None:
    """A key signed against *its own* certificate succeeds (non-vacuity).

    Confirms the rejection property is not vacuous: when the public keys *do*
    match, ``sign_document`` returns a :class:`SignResult` rather than aborting.

    Validates: Requirements 11.3
    """
    bundle = _BUNDLE_POOL[index]
    result = sign_document(
        _DOCUMENT,
        bundle.encrypted_key_pem,
        _KEY_PASSWORD,
        bundle.cert_pem,
    )
    assert isinstance(result, SignResult)
    assert result.pdf_bytes == _DOCUMENT


# --- Unit tests: concrete cross-type and same-type examples ------------------


def test_rsa_key_against_other_rsa_cert_rejected() -> None:
    """An RSA key against a *different* RSA certificate is rejected (R11.3)."""
    rsa_bundles = [b for b in _BUNDLE_POOL if b.is_rsa]
    assert len(rsa_bundles) >= 2
    key_bundle, cert_bundle = rsa_bundles[0], rsa_bundles[1]
    with pytest.raises(SigningError) as exc_info:
        sign_document(
            _DOCUMENT,
            key_bundle.encrypted_key_pem,
            _KEY_PASSWORD,
            cert_bundle.cert_pem,
        )
    assert exc_info.value.code == "key_cert_mismatch"


def test_rsa_key_against_ec_cert_rejected() -> None:
    """An RSA key against an EC certificate is rejected (R11.3).

    A cross-algorithm pair is the clearest mismatch: the key types differ, so
    the public keys cannot match.
    """
    rsa_bundle = next(b for b in _BUNDLE_POOL if b.is_rsa)
    ec_bundle = next(b for b in _BUNDLE_POOL if not b.is_rsa)
    with pytest.raises(SigningError) as exc_info:
        sign_document(
            _DOCUMENT,
            rsa_bundle.encrypted_key_pem,
            _KEY_PASSWORD,
            ec_bundle.cert_pem,
        )
    assert exc_info.value.code == "key_cert_mismatch"


def test_ec_key_against_rsa_cert_rejected() -> None:
    """An EC key against an RSA certificate is rejected (R11.3)."""
    ec_bundle = next(b for b in _BUNDLE_POOL if not b.is_rsa)
    rsa_bundle = next(b for b in _BUNDLE_POOL if b.is_rsa)
    with pytest.raises(SigningError) as exc_info:
        sign_document(
            _DOCUMENT,
            ec_bundle.encrypted_key_pem,
            _KEY_PASSWORD,
            rsa_bundle.cert_pem,
        )
    assert exc_info.value.code == "key_cert_mismatch"


def test_matching_pair_concrete_success() -> None:
    """A concrete matching key/cert pair signs successfully (non-vacuity)."""
    bundle = _BUNDLE_POOL[0]
    result = sign_document(
        _DOCUMENT,
        bundle.encrypted_key_pem,
        _KEY_PASSWORD,
        bundle.cert_pem,
    )
    assert isinstance(result, SignResult)
