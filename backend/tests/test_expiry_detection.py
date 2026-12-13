"""Property 22 — Expiry detection.

For every certificate whose ``expires_at`` is before ``now``,
:func:`app.services.verification_service.verify_document` reports the overall
label ``CERTIFICADO VENCIDO``.

Validates: Requirements 12.6

Isolating expiry
----------------
``CERTIFICADO VENCIDO`` only surfaces when the certificate is otherwise sound:
trusted (issued by the root CA), signature mathematically valid, digest
matching, and not revoked — the documented label precedence
(DOCUMENTO ALTERADO > FIRMA INVÁLIDA > CERTIFICADO NO CONFIABLE >
CERTIFICADO REVOCADO > CERTIFICADO VENCIDO > FIRMA VÁLIDA) means any other
failing check would win. So the test signs an unmutated document with a
trusted, matching, non-revoked certificate and flips a single variable: the
``now`` passed to :func:`verify_document`, moved strictly past the
certificate's ``expires_at``. The only check that can then be ``False`` is the
validity-window check, isolating R12.6.

``now`` generation
------------------
Each certificate in the pre-built signer pool carries its own ``expires_at``.
Hypothesis draws a strictly positive ``timedelta`` and adds it to that instant,
so every ``now`` is guaranteed to fall *after* the certificate expired
(``now > expires_at``). The deltas span seconds to years to exercise the whole
"past the expiration date" region, not just a boundary nudge.

Test setup
----------
Key-pair + certificate generation (RSA dominates) is the expensive part, so a
small module-level pool of pre-built trusted signer bundles (encrypted key +
matching CA-issued certificate + its ``expires_at``, mixing RSA and EC) and a
single shared in-memory SQLite CA are created once. Hypothesis then only picks
*which* signer, *which* base document, and *how far past expiry* to set ``now``.
The deadline is disabled and slow/large health checks suppressed; the property
still runs >=100 examples.
"""

from __future__ import annotations

import tempfile
from dataclasses import dataclass
from datetime import datetime, timedelta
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
    CHECK_NOT_EXPIRED,
    CHECK_SIGNATURE_VALID,
    LABEL_EXPIRED,
    LABEL_VALID,
    verify_document,
)

_TEST_JWT_SECRET = "expiry-detection-secret"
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
    """A trusted signer: encrypted key, matching cert, and its expiry instant."""

    encrypted_key_pem: bytes
    cert_pem: str
    expires_at: datetime


# A single CA/session shared by the pool build and the verification calls: the
# certificates must be issued by the same root that ``verify_document`` reads
# back through ``ca_service.root_certificate_pem`` for them to be trusted.
_TMPDIR = tempfile.TemporaryDirectory()
_SETTINGS = _make_settings(str(Path(_TMPDIR.name) / "ca_key.pem"))
_ENGINE, _DB = _make_engine_session()


def _build_signer_pool() -> list[_SignerBundle]:
    """Pre-build trusted signer bundles (mix of RSA and EC) under the shared CA.

    Each bundle generates a key pair, encrypts the private key as PKCS#8 under a
    fixed password, and issues a CA-signed certificate over the matching public
    key. The issued certificate's ``expires_at`` is captured so each example can
    pick a ``now`` strictly after it. Built once so each example only pays for
    sign + verify, not key generation or issuance.
    """
    ca_service.bootstrap(_DB, _SETTINGS)
    specs = [
        ("Alice RSA", "alice@example.example", True),
        ("Bob RSA", "bob@example.example", True),
        ("Carol EC", "carol@example.example", False),
    ]
    bundles: list[_SignerBundle] = []
    for name, email, is_rsa in specs:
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
        bundles.append(
            _SignerBundle(
                encrypted_key_pem=encrypted,
                cert_pem=issued.cert_pem,
                expires_at=issued.expires_at,
            )
        )
    return bundles


_SIGNER_POOL = _build_signer_pool()
_signer_indexes = st.integers(min_value=0, max_value=len(_SIGNER_POOL) - 1)

# Base documents: arbitrary binary payloads including the empty document. The
# signature is over raw bytes, so no PDF structure is required. Kept small so
# sign + re-verify stays fast.
_documents = st.binary(min_size=0, max_size=256)

# Strictly positive offsets past expiry, from one second to ~10 years, so every
# generated ``now`` lands after the certificate's ``expires_at``.
_past_expiry_deltas = st.integers(
    min_value=1, max_value=10 * 365 * 24 * 60 * 60
).map(lambda secs: timedelta(seconds=secs))


_PBT = settings(
    max_examples=150,
    deadline=None,
    suppress_health_check=[
        HealthCheck.too_slow,
        HealthCheck.data_too_large,
    ],
)


# --- Property 22 -------------------------------------------------------------


@_PBT
@given(
    document=_documents,
    signer_index=_signer_indexes,
    delta=_past_expiry_deltas,
)
def test_expired_certificate_reports_certificado_vencido(
    document: bytes, signer_index: int, delta: timedelta
) -> None:
    """A certificate verified after its expiry reports CERTIFICADO VENCIDO.

    Sign ``document`` with a trusted, non-revoked, matching certificate, then
    verify it with ``now = expires_at + delta`` for a strictly positive
    ``delta``. Every other check holds (digest matches, signature valid,
    trusted, not revoked), so only the validity-window check flips: the overall
    label must be ``CERTIFICADO VENCIDO`` while the signature stays valid.

    Validates: Requirements 12.6
    """
    bundle = _SIGNER_POOL[signer_index]
    result = sign_document(
        document, bundle.encrypted_key_pem, _KEY_PASSWORD, bundle.cert_pem
    )

    now = bundle.expires_at + delta
    # Precondition for this property: ``now`` is strictly past expiry.
    assert now > bundle.expires_at

    verdict = verify_document(
        _DB, document, result.envelope, bundle.cert_pem, now=now, settings=_SETTINGS
    )

    assert verdict.overall_label == LABEL_EXPIRED
    assert verdict.checks[CHECK_NOT_EXPIRED] is False
    assert verdict.checks[CHECK_SIGNATURE_VALID] is True
    assert verdict.signature_valid is True


# --- Unit tests: concrete anchors -------------------------------------------


def test_within_validity_is_valid() -> None:
    """Baseline: verified before ``expires_at`` the same signer is FIRMA VÁLIDA.

    Guards against a vacuous property — expiry detection is only meaningful if
    the certificate verifies as valid *before* it expires. ``now`` is set a
    minute inside the window (X.509 ``not_valid_after`` is stored at
    whole-second granularity, so ``expires_at`` itself can sit a sub-second
    past the encoded bound; stepping safely inside avoids that boundary).
    """
    bundle = _SIGNER_POOL[0]
    document = b"%PDF-1.7\nin-date document\n"
    result = sign_document(
        document, bundle.encrypted_key_pem, _KEY_PASSWORD, bundle.cert_pem
    )
    now = bundle.expires_at - timedelta(minutes=1)
    verdict = verify_document(
        _DB,
        document,
        result.envelope,
        bundle.cert_pem,
        now=now,
        settings=_SETTINGS,
    )
    assert verdict.overall_label == LABEL_VALID
    assert verdict.checks[CHECK_NOT_EXPIRED] is True


def test_one_second_past_expiry_detected() -> None:
    """A single second past ``expires_at`` already reports CERTIFICADO VENCIDO."""
    bundle = _SIGNER_POOL[0]
    document = b"%PDF-1.7\njust expired\n"
    result = sign_document(
        document, bundle.encrypted_key_pem, _KEY_PASSWORD, bundle.cert_pem
    )
    now = bundle.expires_at + timedelta(seconds=1)
    verdict = verify_document(
        _DB, document, result.envelope, bundle.cert_pem, now=now, settings=_SETTINGS
    )
    assert verdict.overall_label == LABEL_EXPIRED
    assert verdict.checks[CHECK_NOT_EXPIRED] is False


def test_long_past_expiry_detected_ec_signer() -> None:
    """An EC signer verified a year past expiry reports CERTIFICADO VENCIDO."""
    bundle = _SIGNER_POOL[-1]  # EC signer
    document = b"%PDF-1.7\nlong expired\n"
    result = sign_document(
        document, bundle.encrypted_key_pem, _KEY_PASSWORD, bundle.cert_pem
    )
    now = bundle.expires_at + timedelta(days=365)
    verdict = verify_document(
        _DB, document, result.envelope, bundle.cert_pem, now=now, settings=_SETTINGS
    )
    assert verdict.overall_label == LABEL_EXPIRED
    assert verdict.signature_valid is True
