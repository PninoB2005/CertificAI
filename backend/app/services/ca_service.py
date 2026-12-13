"""CAService — Certificate Authority bootstrap and issuance (R5, R6).

This service owns the project's single root Certificate Authority: creating its
self-signed root certificate, protecting the CA private key at rest, and issuing
CA-signed X.509 v3 certificates for user digital identities. All cryptographic
primitives are delegated to :mod:`app.services.crypto_service` (a pure PyCA
``cryptography`` wrapper, R18.4); this module adds the X.509 structure, the
at-rest key handling, and the database bookkeeping.

Security invariants
--------------------
* **CA private key is server-only (R5.2).** It is generated here, serialized as
  encrypted PKCS#8 (passphrase from ``Settings.ca_key_passphrase``) and written
  to ``Settings.ca_key_path``. Only a *reference* to that file
  (``encrypted_key_ref``) is stored in the database — never the key bytes — and
  no function returns the private key to a caller outside this module.
* **Idempotent bootstrap (R5.4).** If a root CA already exists (a row in
  ``certificate_authorities`` whose ``encrypted_key_ref`` points at a readable
  encrypted key), :func:`bootstrap` preserves it and returns the existing root
  certificate PEM and key reference unchanged. Re-running bootstrap never mints
  a new root or rewrites the key.

Design shape (for the sibling property tests)
--------------------------------------------
``bootstrap`` returns a small immutable :class:`BootstrapResult` carrying the
CA id, root certificate PEM, and encrypted key reference, so Property 9
(idempotence) can compare two bootstraps by value. ``issue_certificate`` takes
a user *public* key (user key-pair generation is the caller's responsibility,
R6.3) and returns an :class:`IssuedCertificate` with the parsed X.509 object and
its PEM/serial/subject/issuer, so Property 10 (verifies under the CA, issuer
correct) and Property 11 (serial uniqueness) can assert directly on it.
:func:`identity_to_subject` is the public mapping helper Property 7 exercises.
"""

from __future__ import annotations

import os
import secrets
from dataclasses import dataclass
from datetime import datetime, timedelta, timezone

from cryptography import x509
from cryptography.hazmat.primitives import hashes
from cryptography.x509.oid import NameOID
from sqlalchemy.orm import Session

from app.core.config import Settings, get_settings
from app.models.certificate import Certificate
from app.models.certificate_authority import CertificateAuthority
from app.services import crypto_service
from app.services.crypto_service import (
    SupportedPrivateKey,
    SupportedPublicKey,
)

# Validity windows. The root CA is long-lived; issued user certificates get a
# bounded window (R6.2 requires an issue and expiration date).
_ROOT_VALID_DAYS = 3650  # ~10 years
_LEAF_VALID_DAYS = 365  # 1 year

# Serial numbers are random positive integers of up to 159 bits. RFC 5280 (and
# PyCA's ``CertificateBuilder``) cap the serial at 159 bits, so we draw 159 bits
# of randomness — collision-resistant enough that issuance never has to
# coordinate (R6.2 uniqueness; Property 11). DB uniqueness is additionally
# enforced by the ``certificates.serial_number`` unique constraint.
_SERIAL_BITS = 159


class CABootstrapError(Exception):
    """Raised when the CA cannot be bootstrapped or its key cannot be loaded."""


@dataclass(frozen=True)
class BootstrapResult:
    """Outcome of :func:`bootstrap`: the root identity, by value.

    Comparing two results by equality is exactly the idempotence check Property
    9 needs: a second bootstrap must yield the same ``root_cert_pem`` and
    ``encrypted_key_ref`` (and the same persisted ``ca_id``).
    """

    ca_id: int
    root_cert_pem: str
    encrypted_key_ref: str


@dataclass(frozen=True)
class IssuedCertificate:
    """A freshly issued, CA-signed leaf certificate and its metadata.

    Holds the parsed :class:`cryptography.x509.Certificate` so callers (and the
    verification property tests) can check the signature and issuer without
    re-parsing, alongside the PEM and the scalar metadata persisted on the
    ``certificates`` row.
    """

    certificate: x509.Certificate
    cert_pem: str
    serial_number: str
    subject: str
    issuer: str
    signature_algorithm: str
    issued_at: datetime
    expires_at: datetime


# --- Identity -> subject mapping (R4.3, Property 7) --------------------------


def identity_to_subject(*, name: str, email: str) -> x509.Name:
    """Build an X.509 subject ``Name`` from a digital identity (R4.3).

    The certificate subject embeds the identity's *name* as the Common Name and
    the identity's *email* as the Email Address attribute, so an issued
    certificate's subject fields equal the identity's name and email (Property
    7). Both values are included verbatim; empty strings are permitted by X.509
    and left to higher layers to validate.
    """
    return x509.Name(
        [
            x509.NameAttribute(NameOID.COMMON_NAME, name),
            x509.NameAttribute(NameOID.EMAIL_ADDRESS, email),
        ]
    )


def _ca_subject(settings: Settings) -> x509.Name:
    """The root CA's own subject/issuer name, from ``Settings.ca_name``."""
    return x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, settings.ca_name)])


def _new_serial_int() -> int:
    """Return a fresh positive random serial integer under 160 bits (R6.2).

    ``randbits(159)`` yields a value in ``[0, 2**159)``; a zero serial is
    disallowed by RFC 5280, so a drawn zero is nudged to 1. The result's
    ``bit_length()`` is always < 160, satisfying PyCA's serial-size check.
    """
    return secrets.randbits(_SERIAL_BITS) or 1


def _serial_hex(serial_int: int) -> str:
    """Canonical lowercase hex string for a serial integer (DB-stored form)."""
    return format(serial_int, "x")


def _signature_algorithm_name(public_key: SupportedPublicKey) -> str:
    """Human-readable signature algorithm label matching the signing scheme.

    Mirrors :func:`app.services.crypto_service.sign`: RSA keys are signed with
    RSA-PSS/SHA-256 and EC keys with ECDSA/SHA-256. Stored on the certificate
    row (R7.1) and surfaced during verification.
    """
    from cryptography.hazmat.primitives.asymmetric import ec, rsa

    if isinstance(public_key, rsa.RSAPublicKey):
        return "RSA-PSS-SHA256"
    if isinstance(public_key, ec.EllipticCurvePublicKey):
        return "ECDSA-SHA256"
    return "SHA256"


# --- Bootstrap (R5.1, R5.2, R5.4; Property 9) --------------------------------


def _load_existing_ca(db: Session) -> CertificateAuthority | None:
    """Return the single existing root CA row, or ``None``.

    The design has exactly one root CA; if several rows ever exist, the earliest
    (lowest id) is authoritative so bootstrap stays deterministic.
    """
    return (
        db.query(CertificateAuthority)
        .order_by(CertificateAuthority.id.asc())
        .first()
    )


def _ca_key_exists(encrypted_key_ref: str) -> bool:
    """True iff the encrypted CA key file referenced is present and non-empty."""
    try:
        return os.path.isfile(encrypted_key_ref) and os.path.getsize(
            encrypted_key_ref
        ) > 0
    except OSError:
        return False


def _build_self_signed_root(
    ca_key: SupportedPrivateKey, settings: Settings
) -> x509.Certificate:
    """Construct the self-signed X.509 v3 root certificate (R5.1).

    Marks ``BasicConstraints(ca=True, path_length=None)`` as critical so the
    certificate is a valid CA anchor, sets subject == issuer (self-signed), and
    signs with SHA-256.
    """
    subject = _ca_subject(settings)
    now = datetime.now(timezone.utc)
    builder = (
        x509.CertificateBuilder()
        .subject_name(subject)
        .issuer_name(subject)
        .public_key(ca_key.public_key())
        .serial_number(_new_serial_int())
        .not_valid_before(now - timedelta(minutes=1))
        .not_valid_after(now + timedelta(days=_ROOT_VALID_DAYS))
        .add_extension(
            x509.BasicConstraints(ca=True, path_length=None), critical=True
        )
        .add_extension(
            x509.KeyUsage(
                digital_signature=True,
                content_commitment=False,
                key_encipherment=False,
                data_encipherment=False,
                key_agreement=False,
                key_cert_sign=True,
                crl_sign=True,
                encipher_only=False,
                decipher_only=False,
            ),
            critical=True,
        )
    )
    return builder.sign(private_key=ca_key, algorithm=hashes.SHA256())


def bootstrap(db: Session, settings: Settings | None = None) -> BootstrapResult:
    """Idempotently ensure a root CA exists; return its root cert + key ref.

    If a root CA already exists in the database and its encrypted key file is
    present, the existing root certificate PEM and encrypted key reference are
    returned unchanged (R5.4; Property 9) — nothing is regenerated or rewritten.

    Otherwise a CA key pair is generated, a self-signed X.509 v3 root with
    ``BasicConstraints(ca=True)`` is built (R5.1), the private key is written as
    encrypted PKCS#8 to ``Settings.ca_key_path`` (R5.2), and the root cert PEM
    plus the key-file reference are persisted on a ``certificate_authorities``
    row. The CA private key never leaves this function.
    """
    settings = settings or get_settings()

    existing = _load_existing_ca(db)
    if existing is not None and _ca_key_exists(existing.encrypted_key_ref):
        # Idempotent path (R5.4): preserve and return the existing root.
        return BootstrapResult(
            ca_id=existing.id,
            root_cert_pem=existing.root_cert_pem,
            encrypted_key_ref=existing.encrypted_key_ref,
        )

    # Generate the CA key pair (RSA-2048) and self-signed root.
    ca_key = crypto_service.generate_rsa_key()
    root_cert = _build_self_signed_root(ca_key, settings)
    root_cert_pem = crypto_service.certificate_to_pem(root_cert).decode("ascii")

    # Persist the CA private key encrypted at rest (R5.2); store only a reference.
    key_ref = settings.ca_key_path
    _write_encrypted_ca_key(ca_key, key_ref, settings.ca_key_passphrase)

    if existing is not None:
        # A row existed but its key file was missing/unreadable: repair the row
        # in place rather than creating a duplicate CA.
        existing.name = settings.ca_name
        existing.root_cert_pem = root_cert_pem
        existing.encrypted_key_ref = key_ref
        db.add(existing)
        db.commit()
        db.refresh(existing)
        ca_row = existing
    else:
        ca_row = CertificateAuthority(
            name=settings.ca_name,
            root_cert_pem=root_cert_pem,
            encrypted_key_ref=key_ref,
        )
        db.add(ca_row)
        db.commit()
        db.refresh(ca_row)

    return BootstrapResult(
        ca_id=ca_row.id,
        root_cert_pem=ca_row.root_cert_pem,
        encrypted_key_ref=ca_row.encrypted_key_ref,
    )


def _write_encrypted_ca_key(
    ca_key: SupportedPrivateKey, key_ref: str, passphrase: str
) -> None:
    """Write the CA key as encrypted PKCS#8 to ``key_ref`` (R5.2)."""
    encrypted = crypto_service.encrypt_private_key(ca_key, passphrase)
    directory = os.path.dirname(os.path.abspath(key_ref))
    os.makedirs(directory, exist_ok=True)
    with open(key_ref, "wb") as handle:
        handle.write(encrypted)


# --- Root certificate accessor (R5.3) ----------------------------------------


def root_certificate_pem(db: Session, settings: Settings | None = None) -> str:
    """Return the root CA certificate in PEM (R5.3).

    Bootstraps the CA on demand if it does not yet exist, so the public
    trust-anchor accessor always returns a usable PEM. ``settings`` is threaded
    through to :func:`bootstrap` so callers (and tests) can pin the CA key path
    and passphrase rather than relying on the ambient environment.
    """
    existing = _load_existing_ca(db)
    if existing is not None:
        return existing.root_cert_pem
    return bootstrap(db, settings).root_cert_pem


# --- Issuance (R6.1, R6.2; Properties 7, 10, 11) -----------------------------


def _load_ca_private_key(
    ca_row: CertificateAuthority, settings: Settings
) -> SupportedPrivateKey:
    """Decrypt and return the CA private key from its at-rest key file.

    Kept private to this module so the CA key is never handed to any external
    caller (R5.2).
    """
    try:
        with open(ca_row.encrypted_key_ref, "rb") as handle:
            encrypted = handle.read()
    except OSError as exc:
        raise CABootstrapError("CA private key file is unavailable") from exc
    key = crypto_service.decrypt_private_key(encrypted, settings.ca_key_passphrase)
    return key  # type: ignore[return-value]


def sign_crl(
    db: Session,
    builder: x509.CertificateRevocationListBuilder,
    *,
    settings: Settings | None = None,
) -> x509.CertificateRevocationList:
    """Sign a prepared CRL ``builder`` with the CA private key (R10).

    The caller (``CertificateService.build_crl``) assembles the CRL's issuer,
    update window, and revoked-entry list; this function supplies the one thing
    that must stay inside CAService — the CA private key — and signs the CRL
    with it using SHA-256. Keeping the signing here preserves the invariant that
    the CA key never leaves this module (R5.2): callers hand in an unsigned
    builder and receive back a signed :class:`x509.CertificateRevocationList`.

    The CA is bootstrapped on demand if it does not yet exist, so a CRL can be
    produced even before the first issuance.
    """
    settings = settings or get_settings()

    ca_row = _load_existing_ca(db)
    if ca_row is None or not _ca_key_exists(ca_row.encrypted_key_ref):
        bootstrap(db, settings)
        ca_row = _load_existing_ca(db)
        assert ca_row is not None  # bootstrap guarantees a row

    ca_key = _load_ca_private_key(ca_row, settings)
    return builder.sign(private_key=ca_key, algorithm=hashes.SHA256())


def issue_certificate(
    db: Session,
    *,
    identity_name: str,
    identity_email: str,
    public_key: SupportedPublicKey,
    settings: Settings | None = None,
) -> IssuedCertificate:
    """Issue a CA-signed X.509 v3 certificate for a user identity (R6.1, R6.2).

    Builds a leaf certificate whose subject embeds the identity name/email
    (R4.3; :func:`identity_to_subject`), assigns a unique serial, sets a
    validity window and issuer = root CA subject, and signs it with the CA
    private key using SHA-256. The user's own private key is never involved
    here — only their public key — honoring the no-server-persistence rule
    (R6.3). Returns the parsed certificate and its metadata; persistence of the
    ``certificates`` row is handled by the orchestrating CertificateService
    (task 15/17), which this function supports by returning everything that row
    needs.
    """
    settings = settings or get_settings()

    ca_row = _load_existing_ca(db)
    if ca_row is None or not _ca_key_exists(ca_row.encrypted_key_ref):
        # Ensure a usable CA before issuing.
        bootstrap(db, settings)
        ca_row = _load_existing_ca(db)
        assert ca_row is not None  # bootstrap guarantees a row

    ca_key = _load_ca_private_key(ca_row, settings)
    issuer = _ca_subject(settings)
    subject = identity_to_subject(name=identity_name, email=identity_email)

    serial_int = _new_serial_int()
    now = datetime.now(timezone.utc)
    not_before = now - timedelta(minutes=1)
    not_after = now + timedelta(days=_LEAF_VALID_DAYS)

    cert = (
        x509.CertificateBuilder()
        .subject_name(subject)
        .issuer_name(issuer)
        .public_key(public_key)
        .serial_number(serial_int)
        .not_valid_before(not_before)
        .not_valid_after(not_after)
        .add_extension(
            x509.BasicConstraints(ca=False, path_length=None), critical=True
        )
        .add_extension(
            x509.KeyUsage(
                digital_signature=True,
                content_commitment=True,
                key_encipherment=False,
                data_encipherment=False,
                key_agreement=False,
                key_cert_sign=False,
                crl_sign=False,
                encipher_only=False,
                decipher_only=False,
            ),
            critical=True,
        )
        .sign(private_key=ca_key, algorithm=hashes.SHA256())
    )

    cert_pem = crypto_service.certificate_to_pem(cert).decode("ascii")
    return IssuedCertificate(
        certificate=cert,
        cert_pem=cert_pem,
        serial_number=_serial_hex(serial_int),
        subject=subject.rfc4514_string(),
        issuer=issuer.rfc4514_string(),
        signature_algorithm=_signature_algorithm_name(public_key),
        issued_at=not_before,
        expires_at=not_after,
    )
