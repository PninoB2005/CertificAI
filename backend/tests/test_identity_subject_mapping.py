"""Property 7 — Identity-to-subject mapping.

For every digital identity, the issued certificate's subject fields equal the
identity's name and email: the subject Common Name equals the identity name and
the subject Email Address attribute equals the identity email (R4.3). This holds
both for the pure mapping helper :func:`app.services.ca_service.identity_to_subject`
and, end to end, for the subject of a certificate produced by
:func:`app.services.ca_service.issue_certificate`.

Validates: Requirements 4.3

Test setup
----------
Each example uses an isolated in-memory SQLite database (``StaticPool`` so the
single connection is shared) and a throwaway temp directory for the encrypted
CA key, driven through a per-example :class:`Settings`. ``issue_certificate``
bootstraps the CA on demand (one RSA-2048 CA key per temp DB), which is the
dominant cost, so the deadline is disabled and ``too_slow`` /
``function_scoped_fixture`` health checks are suppressed; the property still
runs >=100 examples.

The user public keys embedded in issued certificates are drawn from a small
pre-generated pool of EC-P256 keys (via ``st.sampled_from``) rather than
generating a key per example — the mapping under test concerns the *subject*,
not the key, so reusing a handful of keys keeps the property fast without
weakening it.
"""

from __future__ import annotations

import tempfile
from pathlib import Path

from cryptography import x509
from cryptography.x509.oid import NameOID
from hypothesis import HealthCheck, given, settings
from hypothesis import strategies as st
from sqlalchemy import create_engine
from sqlalchemy.orm import Session, sessionmaker
from sqlalchemy.pool import StaticPool

from app.core.config import Settings
from app.models import Base
from app.services import ca_service, crypto_service

_TEST_JWT_SECRET = "identity-subject-test-secret"
_TEST_CA_PASSPHRASE = "Str0ng-CA-Pass!"
_TEST_CA_NAME = "CertificAI Root CA"


# --- Pre-generated user public-key pool -------------------------------------
# EC-P256 keygen is far cheaper than RSA-2048, and the subject mapping does not
# depend on the key, so a small fixed pool sampled by Hypothesis keeps each
# example fast while still varying the embedded public key.
_PUBLIC_KEY_POOL = [crypto_service.generate_ec_key().public_key() for _ in range(5)]
_public_keys = st.sampled_from(_PUBLIC_KEY_POOL)


# --- Identity field strategies ----------------------------------------------
# Common Name is an X.509 DirectoryString (UTF8String here) with a 64-character
# upper bound; generate non-empty, non-whitespace-only names without control
# characters. Email Address is an IA5String (ASCII); generate realistic,
# non-empty local@domain addresses to stay within the attribute's encoding.
_names = st.text(
    alphabet=st.characters(
        min_codepoint=0x20,
        max_codepoint=0x7E,
        blacklist_characters="\x00",
    ),
    min_size=1,
    max_size=64,
).filter(lambda s: s.strip() != "")

_ascii_token = st.text(
    alphabet="abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789._-",
    min_size=1,
    max_size=24,
).filter(lambda s: s.strip() != "")


@st.composite
def _emails(draw: st.DrawFn) -> str:
    local = draw(_ascii_token)
    domain = draw(_ascii_token)
    tld = draw(
        st.text(alphabet="abcdefghijklmnopqrstuvwxyz", min_size=2, max_size=6)
    )
    return f"{local}@{domain}.{tld}"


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
        CA_KEY_PASSPHRASE=_TEST_CA_PASSPHRASE,
        CA_KEY_PATH=ca_key_path,
        CA_NAME=_TEST_CA_NAME,
    )


def _single_value(name: x509.Name, oid: x509.ObjectIdentifier) -> str:
    """Return the sole attribute value for ``oid`` in ``name``.

    The mapping places exactly one Common Name and one Email Address, so there
    is always exactly one attribute per OID to read back.
    """
    attributes = name.get_attributes_for_oid(oid)
    assert len(attributes) == 1, (
        f"expected exactly one attribute for {oid}, got {len(attributes)}"
    )
    return attributes[0].value


# --- Property 7: mapping helper ---------------------------------------------


@_PBT
@given(name=_names, email=_emails())
def test_identity_to_subject_embeds_name_and_email(name: str, email: str) -> None:
    """``identity_to_subject`` puts the name in CN and the email in emailAddress.

    The returned X.509 ``Name`` carries the identity name as its Common Name and
    the identity email as its Email Address attribute, verbatim (R4.3).

    Validates: Requirements 4.3
    """
    subject = ca_service.identity_to_subject(name=name, email=email)

    assert _single_value(subject, NameOID.COMMON_NAME) == name
    assert _single_value(subject, NameOID.EMAIL_ADDRESS) == email


# --- Property 7: end-to-end through issuance --------------------------------


@_PBT
@given(name=_names, email=_emails(), public_key=_public_keys)
def test_issued_certificate_subject_matches_identity(
    name: str, email: str, public_key: object
) -> None:
    """An issued certificate's subject CN/email equal the identity's (R4.3).

    Issuing a certificate for the identity ``(name, email)`` yields a leaf whose
    parsed subject has Common Name == ``name`` and Email Address == ``email``.
    The property is checked on the parsed ``x509.Certificate`` (re-loaded from
    its PEM) so it reflects what consumers of the certificate actually see.

    Validates: Requirements 4.3
    """
    with tempfile.TemporaryDirectory() as tmp:
        key_path = str(Path(tmp) / "ca_key.pem")
        app_settings = _make_settings(key_path)
        db = _make_session()
        try:
            issued = ca_service.issue_certificate(
                db,
                identity_name=name,
                identity_email=email,
                public_key=public_key,  # type: ignore[arg-type]
                settings=app_settings,
            )

            subject = issued.certificate.subject
            assert _single_value(subject, NameOID.COMMON_NAME) == name
            assert _single_value(subject, NameOID.EMAIL_ADDRESS) == email

            # The subject must survive PEM serialization unchanged, since that
            # is the form persisted and handed to clients.
            reloaded = x509.load_pem_x509_certificate(
                issued.cert_pem.encode("ascii")
            )
            assert _single_value(reloaded.subject, NameOID.COMMON_NAME) == name
            assert _single_value(reloaded.subject, NameOID.EMAIL_ADDRESS) == email
        finally:
            db.close()


# --- Unit tests: concrete mapping examples ----------------------------------


def test_mapping_concrete_example() -> None:
    """A concrete identity maps to the expected CN/email subject (R4.3)."""
    subject = ca_service.identity_to_subject(
        name="Ada Lovelace", email="ada@example.org"
    )
    assert _single_value(subject, NameOID.COMMON_NAME) == "Ada Lovelace"
    assert _single_value(subject, NameOID.EMAIL_ADDRESS) == "ada@example.org"


def test_issued_certificate_concrete_example() -> None:
    """A concretely issued certificate carries the identity in its subject."""
    public_key = crypto_service.generate_ec_key().public_key()
    with tempfile.TemporaryDirectory() as tmp:
        key_path = str(Path(tmp) / "ca_key.pem")
        app_settings = _make_settings(key_path)
        db = _make_session()
        try:
            issued = ca_service.issue_certificate(
                db,
                identity_name="Grace Hopper",
                identity_email="grace@navy.mil",
                public_key=public_key,
                settings=app_settings,
            )
            subject = issued.certificate.subject
            assert _single_value(subject, NameOID.COMMON_NAME) == "Grace Hopper"
            assert (
                _single_value(subject, NameOID.EMAIL_ADDRESS) == "grace@navy.mil"
            )
        finally:
            db.close()
