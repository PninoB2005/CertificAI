"""Property 14 — Certificate PEM export round trip.

For every certificate issued by :func:`app.services.ca_service.issue_certificate`,
exporting it for download via
:func:`app.services.certificate_service.export_certificate` yields PEM/CRT bytes
that parse back to an X.509 certificate whose serial number equals the issued
certificate's serial number (R8.1).

Validates: Requirements 8.1

Test setup
----------
Each example bootstraps a fresh in-memory SQLite CA (``StaticPool`` so the one
connection is shared) with a throwaway temp directory for the encrypted CA key,
matching the pattern in ``test_ca_bootstrap_idempotence.py`` /
``test_issued_cert_verifies_under_ca.py``. User key-pair generation dominates
runtime, so a small module-level pool of pre-generated EC-P256 public keys is
reused across examples; Hypothesis only picks *which* pooled key and *which*
identity to issue for. The deadline is disabled and the slow /
function-scoped-fixture health checks are suppressed; the property still runs
>=100 examples.

The export path under test is the production :func:`export_certificate`, which
reads a persisted certificate's ``cert_pem``. Since the round-trip property only
depends on that field, each example feeds ``export_certificate`` an unpersisted
:class:`~app.models.certificate.Certificate` carrying the issued PEM — keeping
the test focused on export↔parse without reaching into modules owned by sibling
tasks.
"""

from __future__ import annotations

import string
import tempfile
from pathlib import Path

from cryptography import x509
from hypothesis import HealthCheck, given, settings
from hypothesis import strategies as st
from sqlalchemy import create_engine
from sqlalchemy.orm import Session, sessionmaker
from sqlalchemy.pool import StaticPool

from app.core.config import Settings
from app.models import Base
from app.models.certificate import Certificate
from app.services import ca_service, crypto_service
from app.services.certificate_service import export_certificate

_TEST_JWT_SECRET = "cert-pem-export-test-secret"
_CA_NAME = "CertificAI Root CA"
_CA_PASSPHRASE = "Str0ng-CA-Pass!"


# --- Pre-generated user public-key pool (keep issuance fast) -----------------
#
# A small fixed pool of EC-P256 public keys built once at import time; Hypothesis
# picks an index. EC generation is cheap and the export round trip is agnostic
# to the subject key type (the stored PEM round-trips identically).
def _build_public_key_pool() -> list[crypto_service.SupportedPublicKey]:
    return [crypto_service.generate_ec_key().public_key() for _ in range(6)]


_PUBLIC_KEY_POOL = _build_public_key_pool()

# Identity names/emails: printable, non-empty where it matters (R4.3 embeds them
# in the subject; the export round trip must be independent of their contents).
_names = st.text(
    alphabet=string.ascii_letters + string.digits + " .-_", min_size=1, max_size=40
).filter(lambda s: s.strip() != "")
_emails = st.builds(
    lambda u, d: f"{u}@{d}.example",
    st.text(
        alphabet=string.ascii_lowercase + string.digits + ".", min_size=1, max_size=20
    ).filter(lambda s: s.strip(".") != ""),
    st.text(alphabet=string.ascii_lowercase, min_size=1, max_size=12),
)
_key_indexes = st.integers(min_value=0, max_value=len(_PUBLIC_KEY_POOL) - 1)

_PBT = settings(
    max_examples=120,
    deadline=None,
    suppress_health_check=[
        HealthCheck.too_slow,
        HealthCheck.data_too_large,
        HealthCheck.function_scoped_fixture,
    ],
)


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


# --- Property 14 -------------------------------------------------------------


@_PBT
@given(name=_names, email=_emails, key_index=_key_indexes)
def test_exported_pem_round_trips_to_same_serial(
    name: str, email: str, key_index: int
) -> None:
    """Exported PEM/CRT parses back to a cert with the same serial (R8.1).

    After bootstrapping the CA and issuing a certificate for an arbitrary
    identity and pooled public key, the bytes returned by
    :func:`export_certificate` must:

    * parse as a valid X.509 certificate, and
    * carry a serial number equal to the issued certificate's serial — compared
      both against the live ``x509`` object's integer serial and the
      DB-stored lowercase-hex ``IssuedCertificate.serial_number``.

    Validates: Requirements 8.1
    """
    public_key = _PUBLIC_KEY_POOL[key_index]
    with tempfile.TemporaryDirectory() as tmp:
        key_path = str(Path(tmp) / "ca_key.pem")
        app_settings = _make_settings(key_path)
        db = _make_session()
        try:
            ca_service.bootstrap(db, app_settings)
            issued = ca_service.issue_certificate(
                db,
                identity_name=name,
                identity_email=email,
                public_key=public_key,
                settings=app_settings,
            )

            # Export the issued certificate exactly as the download endpoint
            # would: via the production export_certificate accessor, fed a
            # Certificate row carrying the issued PEM.
            row = Certificate(cert_pem=issued.cert_pem)
            exported = export_certificate(row)

            assert isinstance(exported, bytes)
            assert exported.startswith(b"-----BEGIN CERTIFICATE-----")

            # The exported PEM (served identically as .pem or .crt) parses back
            # to an X.509 certificate.
            reparsed = x509.load_pem_x509_certificate(exported)

            # Same serial as the issued certificate — via the x509 object and
            # the DB-stored hex form.
            assert reparsed.serial_number == issued.certificate.serial_number
            assert format(reparsed.serial_number, "x") == issued.serial_number

            # And it is the very same certificate that was issued.
            assert reparsed == issued.certificate
        finally:
            db.close()


# --- Unit tests: concrete export round-trip examples -------------------------


def test_export_round_trip_concrete_ec() -> None:
    """A concrete EC-keyed issuance exports to PEM with a matching serial."""
    with tempfile.TemporaryDirectory() as tmp:
        key_path = str(Path(tmp) / "ca_key.pem")
        app_settings = _make_settings(key_path)
        db = _make_session()
        try:
            ca_service.bootstrap(db, app_settings)
            user_pub = crypto_service.generate_ec_key().public_key()
            issued = ca_service.issue_certificate(
                db,
                identity_name="Alice Example",
                identity_email="alice@example.example",
                public_key=user_pub,
                settings=app_settings,
            )

            exported = export_certificate(Certificate(cert_pem=issued.cert_pem))
            reparsed = x509.load_pem_x509_certificate(exported)

            assert reparsed.serial_number == issued.certificate.serial_number
            assert format(reparsed.serial_number, "x") == issued.serial_number
        finally:
            db.close()


def test_export_round_trip_concrete_rsa() -> None:
    """A concrete RSA-keyed issuance exports to PEM with a matching serial."""
    with tempfile.TemporaryDirectory() as tmp:
        key_path = str(Path(tmp) / "ca_key.pem")
        app_settings = _make_settings(key_path)
        db = _make_session()
        try:
            ca_service.bootstrap(db, app_settings)
            user_pub = crypto_service.generate_rsa_key().public_key()
            issued = ca_service.issue_certificate(
                db,
                identity_name="Bob Example",
                identity_email="bob@example.example",
                public_key=user_pub,
                settings=app_settings,
            )

            exported = export_certificate(Certificate(cert_pem=issued.cert_pem))
            reparsed = x509.load_pem_x509_certificate(exported)

            assert reparsed.serial_number == issued.certificate.serial_number
            assert format(reparsed.serial_number, "x") == issued.serial_number
        finally:
            db.close()
