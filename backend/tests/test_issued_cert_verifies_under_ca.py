"""Property 10 — Issued certificates verify under the CA and issuer is correct.

For every certificate issued by :func:`app.services.ca_service.issue_certificate`,
two things must hold (R6.1, R6.2):

* **It is genuinely CA-signed.** The certificate's signature verifies against
  the *root CA's* public key — i.e. the leaf was signed by the root's private
  key with SHA-256 and the algorithm matching the CA key (RSA/PKCS#1 v1.5 as
  emitted by PyCA's ``CertificateBuilder``). We verify this two ways: the
  explicit low-level check (root public key over ``tbs_certificate_bytes`` with
  the certificate's own ``signature_hash_algorithm``), and an X.509 path-style
  cross-check that the leaf's ``issuer`` matches the root's ``subject``.
* **Its issuer equals the root subject.** Both the parsed ``x509`` issuer and
  the ``IssuedCertificate.issuer`` string equal the root certificate's subject
  (the CA name from settings).

Validates: Requirements 6.1, 6.2

Test setup
----------
Each example bootstraps a fresh in-memory SQLite CA (``StaticPool`` so the one
connection is shared) with a throwaway temp directory for the encrypted CA key.
User key-pair generation (RSA-2048 / EC-P256) is the dominant cost, so a small
module-level pool of pre-generated public keys (a mix of RSA and EC) is reused
across examples; Hypothesis only picks *which* pooled key and *which* identity
to issue for. The deadline is disabled and the slow / function-scoped-fixture
health checks are suppressed; the property still runs >=100 examples.
"""

from __future__ import annotations

import string
import tempfile
from pathlib import Path

from cryptography import x509
from cryptography.hazmat.primitives.asymmetric import ec, padding, rsa
from cryptography.x509.oid import NameOID
from hypothesis import HealthCheck, given, settings
from hypothesis import strategies as st
from sqlalchemy import create_engine
from sqlalchemy.orm import Session, sessionmaker
from sqlalchemy.pool import StaticPool

from app.core.config import Settings
from app.models import Base
from app.services import ca_service, crypto_service

_TEST_JWT_SECRET = "issued-cert-verify-test-secret"
_CA_NAME = "CertificAI Root CA"
_CA_PASSPHRASE = "Str0ng-CA-Pass!"


# --- Pre-generated user public-key pool (keep issuance fast) -----------------
#
# RSA-2048 generation dominates runtime, so build a small fixed pool once at
# import time and let Hypothesis pick an index. A mix of RSA and EC exercises
# both key types flowing through issuance.
def _build_public_key_pool() -> list[crypto_service.SupportedPublicKey]:
    keys: list[crypto_service.SupportedPublicKey] = []
    for _ in range(3):
        keys.append(crypto_service.generate_rsa_key().public_key())
    for _ in range(3):
        keys.append(crypto_service.generate_ec_key().public_key())
    return keys


_PUBLIC_KEY_POOL = _build_public_key_pool()

# Identity names/emails: printable, non-empty where it matters. Email uses a
# simple shape; the subject embeds both verbatim (R4.3) and issuance must not
# care about their exact contents.
_names = st.text(
    alphabet=string.ascii_letters + string.digits + " .-_", min_size=1, max_size=40
).filter(lambda s: s.strip() != "")
_emails = st.builds(
    lambda u, d: f"{u}@{d}.example",
    st.text(alphabet=string.ascii_lowercase + string.digits + ".", min_size=1, max_size=20).filter(
        lambda s: s.strip(".") != ""
    ),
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


def _verify_signed_by(child: x509.Certificate, issuer: x509.Certificate) -> bool:
    """Low-level check: ``child`` was signed by ``issuer``'s private key.

    Verifies the child's signature over its ``tbs_certificate_bytes`` using the
    issuer's public key, the child's own ``signature_hash_algorithm``, and the
    padding appropriate to the issuer key type. Returns ``True`` on a valid
    signature, ``False`` if the signature does not verify.
    """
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


# --- Property 10 -------------------------------------------------------------


@_PBT
@given(name=_names, email=_emails, key_index=_key_indexes)
def test_issued_cert_verifies_under_ca_and_issuer_is_root_subject(
    name: str, email: str, key_index: int
) -> None:
    """An issued cert verifies under the CA and its issuer is the root subject.

    After bootstrapping the CA and issuing a certificate for an arbitrary
    identity and pooled public key:

    * the leaf signature verifies against the root CA public key (R6.1), and
    * the leaf issuer equals the root certificate subject (R6.2), both on the
      parsed ``x509`` object and the returned ``IssuedCertificate.issuer``.

    Validates: Requirements 6.1, 6.2
    """
    public_key = _PUBLIC_KEY_POOL[key_index]
    with tempfile.TemporaryDirectory() as tmp:
        key_path = str(Path(tmp) / "ca_key.pem")
        settings = _make_settings(key_path)
        db = _make_session()
        try:
            boot = ca_service.bootstrap(db, settings)
            root = x509.load_pem_x509_certificate(
                boot.root_cert_pem.encode("ascii")
            )

            issued = ca_service.issue_certificate(
                db,
                identity_name=name,
                identity_email=email,
                public_key=public_key,
                settings=settings,
            )
            leaf = issued.certificate

            # (a) The leaf signature verifies against the CA / root public key.
            assert _verify_signed_by(leaf, root) is True

            # (b) Issuer equals the root subject — parsed x509 and string form.
            assert leaf.issuer == root.subject
            assert issued.issuer == root.subject.rfc4514_string()

            # The leaf really carries the user's public key and the requested
            # identity (sanity around the signed payload, not a separate prop).
            assert crypto_service.public_keys_match(
                leaf.public_key(), public_key
            )
            cn = leaf.subject.get_attributes_for_oid(NameOID.COMMON_NAME)[0].value
            assert cn == name

            # The returned PEM parses back to the same certificate.
            reparsed = x509.load_pem_x509_certificate(
                issued.cert_pem.encode("ascii")
            )
            assert reparsed == leaf
        finally:
            db.close()


@_PBT
@given(
    data=st.data(),
    name=_names,
    email=_emails,
    key_index=_key_indexes,
)
def test_issued_cert_does_not_verify_under_a_foreign_ca(
    data: st.DataObject, name: str, email: str, key_index: int
) -> None:
    """A leaf issued by one CA must not verify under a different root.

    Negative companion to the main property: tampering the trust anchor (an
    independently bootstrapped root with a different CA key) breaks the
    signature check, confirming the positive case is not vacuous.

    Validates: Requirements 6.1
    """
    public_key = _PUBLIC_KEY_POOL[key_index]
    with tempfile.TemporaryDirectory() as tmp_a, tempfile.TemporaryDirectory() as tmp_b:
        settings_a = _make_settings(str(Path(tmp_a) / "ca_key.pem"))
        settings_b = _make_settings(str(Path(tmp_b) / "ca_key.pem"))
        db_a = _make_session()
        db_b = _make_session()
        try:
            ca_service.bootstrap(db_a, settings_a)
            boot_b = ca_service.bootstrap(db_b, settings_b)
            foreign_root = x509.load_pem_x509_certificate(
                boot_b.root_cert_pem.encode("ascii")
            )

            issued = ca_service.issue_certificate(
                db_a,
                identity_name=name,
                identity_email=email,
                public_key=public_key,
                settings=settings_a,
            )
            # The leaf was signed by CA A, so it must not verify under CA B.
            assert _verify_signed_by(issued.certificate, foreign_root) is False
        finally:
            db_a.close()
            db_b.close()


# --- Unit tests: concrete issuance example -----------------------------------


def test_issue_certificate_signed_by_root_concrete() -> None:
    """A concrete RSA issuance verifies under the bootstrapped root (R6.1/R6.2)."""
    with tempfile.TemporaryDirectory() as tmp:
        key_path = str(Path(tmp) / "ca_key.pem")
        settings = _make_settings(key_path)
        db = _make_session()
        try:
            boot = ca_service.bootstrap(db, settings)
            root = x509.load_pem_x509_certificate(
                boot.root_cert_pem.encode("ascii")
            )
            user_pub = crypto_service.generate_rsa_key().public_key()

            issued = ca_service.issue_certificate(
                db,
                identity_name="Alice Example",
                identity_email="alice@example.example",
                public_key=user_pub,
                settings=settings,
            )

            assert _verify_signed_by(issued.certificate, root) is True
            assert issued.certificate.issuer == root.subject
            assert issued.issuer == root.subject.rfc4514_string()
        finally:
            db.close()


def test_issue_certificate_ec_signed_by_root_concrete() -> None:
    """A concrete EC-keyed issuance still verifies under the RSA root CA."""
    with tempfile.TemporaryDirectory() as tmp:
        key_path = str(Path(tmp) / "ca_key.pem")
        settings = _make_settings(key_path)
        db = _make_session()
        try:
            boot = ca_service.bootstrap(db, settings)
            root = x509.load_pem_x509_certificate(
                boot.root_cert_pem.encode("ascii")
            )
            user_pub = crypto_service.generate_ec_key().public_key()

            issued = ca_service.issue_certificate(
                db,
                identity_name="Bob Example",
                identity_email="bob@example.example",
                public_key=user_pub,
                settings=settings,
            )

            assert _verify_signed_by(issued.certificate, root) is True
            assert issued.certificate.issuer == root.subject
        finally:
            db.close()
