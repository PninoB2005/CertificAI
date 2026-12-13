"""VerificationService — detached PDF signature verification (R12).

Given an original PDF, a detached ``.sig`` envelope, and the signer's
certificate, this service runs every verification check R12 calls for and
reduces them to exactly one Spanish overall label. All cryptography is delegated
to :mod:`app.services.crypto_service` (R18.4); trust-chain, validity-window, and
CRL inputs come from :mod:`app.services.ca_service` /
:mod:`app.services.certificate_service`.

The six checks (R12.1, R12.2)
-----------------------------
:func:`verify_document` performs, independently:

* **digest match** — recompute SHA-256 over the PDF bytes and compare to the
  envelope's ``document_sha256`` (R12.1, R12.4);
* **signature valid** — extract the certificate's public key and verify the raw
  signature against the PDF bytes with the certificate's algorithm (R12.1); this
  boolean is always recorded and reported *separately from trust* (R12.9);
* **trusted** — is the certificate issued/signed by the trusted Root CA
  (R12.2, R12.8)?
* **not expired** — is ``now`` within the certificate's validity window
  (R12.6)?
* **not revoked** — is the certificate's serial absent from the CRL (R12.7)?

Every check result lands in :attr:`VerificationResult.checks`, so callers and
the persistence layer (task 23) always see the full per-check map regardless of
the overall label (R12.10).

Overall-label precedence
-------------------------
The checks above are combined into exactly one label by this fixed precedence
(highest first); the ordering is chosen so each single-condition property
(tasks 22.1–22.6) resolves to its own label:

1. ``DOCUMENTO ALTERADO`` — the recomputed digest differs from the signed
   digest (R12.4). Tamper dominates everything: a mutated document can never be
   reported as merely an invalid signature.
2. ``FIRMA INVÁLIDA`` — the digest still matches but the signature fails
   cryptographic verification (R12.5), e.g. corrupted signature bytes. Because
   the digest matched, this is distinct from tamper.
3. ``CERTIFICADO NO CONFIABLE`` — the signature is mathematically valid but the
   certificate was not issued by the trusted Root CA (R12.8). Trust is assessed
   before revocation/expiry because revocation and validity are only meaningful
   relative to *our* CA; an untrusted certificate's position in our CRL or its
   dates are not authoritative.
4. ``CERTIFICADO REVOCADO`` — trusted, valid signature, but the serial is in the
   CRL (R12.7).
5. ``CERTIFICADO VENCIDO`` — trusted, valid signature, not revoked, but past the
   expiration date (R12.6).
6. ``FIRMA VÁLIDA`` — all checks pass (R12.3).

Only one acceptance criterion is exercised at a time by the property tests, so a
certificate that happens to be both revoked and expired, for instance, reports
``CERTIFICADO REVOCADO`` under this documented precedence — a consistent,
defensible choice rather than an ambiguity.

Signature validity is reported independently of trust (R12.9): even when the
overall label is ``CERTIFICADO REVOCADO`` / ``CERTIFICADO VENCIDO`` /
``CERTIFICADO NO CONFIABLE``, ``checks["signature_valid"]`` and
:attr:`VerificationResult.signature_valid` still carry the true mathematical
result.
"""

from __future__ import annotations

from dataclasses import dataclass, field
from datetime import datetime, timezone
from typing import Union

from cryptography import x509
from cryptography.exceptions import InvalidSignature
from sqlalchemy.orm import Session

from app.core.config import Settings, get_settings
from app.services import ca_service, certificate_service, crypto_service
from app.services.crypto_service import CryptoError
from app.services.signing_service import (
    SignatureEnvelope,
    SigningError,
    parse_envelope,
)

# --- Overall labels (R12.3–R12.8). Exposed as constants so callers, the ---
# frontend contract, and the property tests reference one source of truth. ---
LABEL_VALID = "FIRMA VÁLIDA"
LABEL_TAMPERED = "DOCUMENTO ALTERADO"
LABEL_INVALID_SIGNATURE = "FIRMA INVÁLIDA"
LABEL_EXPIRED = "CERTIFICADO VENCIDO"
LABEL_REVOKED = "CERTIFICADO REVOCADO"
LABEL_UNTRUSTED = "CERTIFICADO NO CONFIABLE"

# Per-check map keys. Each is a boolean recorded on every verification.
CHECK_DIGEST_MATCH = "digest_match"
CHECK_SIGNATURE_VALID = "signature_valid"
CHECK_TRUSTED = "trusted"
CHECK_NOT_EXPIRED = "not_expired"
CHECK_NOT_REVOKED = "not_revoked"


@dataclass(frozen=True)
class VerificationResult:
    """The full outcome of a verification (R12.10 display + persistence fields).

    Carries everything the UI shows and the ``verification_records`` row stores:
    the computed digest, signature algorithm, certificate holder/issuer, the
    validation instant, the per-check boolean map, the single overall
    :attr:`overall_label`, and the trust-independent :attr:`signature_valid`
    boolean (R12.9). It is plain data (JSON-serializable via :meth:`to_dict`) so
    task 23 can persist it and the endpoint can return it directly.
    """

    overall_label: str
    signature_valid: bool
    computed_sha256: str
    signature_algorithm: str
    certificate_holder: str
    certificate_issuer: str
    certificate_serial: str
    validation_date: datetime
    checks: dict[str, bool] = field(default_factory=dict)

    def to_dict(self) -> dict[str, object]:
        """Serialize to a JSON-ready dict for persistence/display (R12.10)."""
        return {
            "overall_label": self.overall_label,
            "signature_valid": self.signature_valid,
            "computed_sha256": self.computed_sha256,
            "signature_algorithm": self.signature_algorithm,
            "certificate_holder": self.certificate_holder,
            "certificate_issuer": self.certificate_issuer,
            "certificate_serial": self.certificate_serial,
            "validation_date": self.validation_date.isoformat(),
            "checks": dict(self.checks),
        }


# Accepted ``.sig`` input: raw bytes/text or an already-parsed envelope.
SigInput = Union[bytes, str, SignatureEnvelope]


def _as_envelope(sig_envelope: SigInput) -> SignatureEnvelope:
    """Coerce the ``.sig`` input into a :class:`SignatureEnvelope`.

    Accepts an already-parsed envelope (passed straight through) or raw JSON
    bytes/text, which are parsed with :func:`signing_service.parse_envelope`.
    A malformed envelope surfaces as :class:`SigningError` (code
    ``"invalid_envelope"``) from that parser.
    """
    if isinstance(sig_envelope, SignatureEnvelope):
        return sig_envelope
    return parse_envelope(sig_envelope)


def _as_aware_utc(value: datetime) -> datetime:
    """Normalise a datetime to timezone-aware UTC for safe comparison.

    Mirrors :func:`certificate_service._as_aware_utc`: naive datetimes are
    assumed UTC, aware ones are converted, so the certificate's validity window
    and ``now`` always compare on the same scale.
    """
    if value.tzinfo is None:
        return value.replace(tzinfo=timezone.utc)
    return value.astimezone(timezone.utc)


def _cert_not_before(certificate: x509.Certificate) -> datetime:
    """Return the certificate's ``not_valid_before`` as aware UTC."""
    try:
        return certificate.not_valid_before_utc
    except AttributeError:  # cryptography < 42 fallback
        return certificate.not_valid_before.replace(tzinfo=timezone.utc)


def _cert_not_after(certificate: x509.Certificate) -> datetime:
    """Return the certificate's ``not_valid_after`` as aware UTC."""
    try:
        return certificate.not_valid_after_utc
    except AttributeError:  # cryptography < 42 fallback
        return certificate.not_valid_after.replace(tzinfo=timezone.utc)


def _is_within_validity(certificate: x509.Certificate, now: datetime) -> bool:
    """True iff ``now`` is within the certificate's validity window (R12.6).

    The check is inclusive of both bounds: a certificate is valid from
    ``not_valid_before`` up to and including ``not_valid_after`` and only
    expires once ``now`` passes the latter, matching the "past its expiration
    date" wording of R12.6.
    """
    moment = _as_aware_utc(now)
    return _cert_not_before(certificate) <= moment <= _cert_not_after(certificate)


def _is_trusted_by_root(
    certificate: x509.Certificate, root_cert: x509.Certificate
) -> bool:
    """True iff ``certificate`` was issued and signed by ``root_cert`` (R12.8).

    Trust-chain validation here means two things hold together: the leaf's
    issuer name equals the root's subject name, and the leaf's signature
    verifies under the root's public key. Both are required — matching only the
    issuer name without a valid signature would accept a forged certificate, and
    a valid signature from a different-named issuer is not our root. Signature
    verification is delegated to PyCA via
    :meth:`x509.Certificate.verify_directly_issued_by`, which checks the
    signature, the issuer/subject name match, and (where present) validity
    ordering using the recognized library rather than any custom primitive
    (R18.4). Any failure — bad signature, name mismatch, unsupported algorithm —
    is reported as "not trusted" rather than raised, keeping verification total.
    """
    try:
        certificate.verify_directly_issued_by(root_cert)
        return True
    except (InvalidSignature, ValueError, TypeError):
        return False


def _signature_is_valid(
    certificate: x509.Certificate,
    envelope: SignatureEnvelope,
    pdf_bytes: bytes,
) -> bool:
    """True iff the envelope signature verifies over ``pdf_bytes`` (R12.1).

    Extracts the certificate's public key and verifies the raw (base64-decoded)
    signature against the original PDF bytes with
    :func:`crypto_service.verify`, which dispatches RSA-PSS/SHA-256 or
    ECDSA/SHA-256 by key type. Any malformed signature encoding or unsupported
    key type is treated as an invalid signature (``False``) rather than raising,
    so this leg is total — the overall label, not an exception, reports the
    failure.
    """
    try:
        public_key = certificate.public_key()
        signature_bytes = envelope.signature_bytes()
        return crypto_service.verify(public_key, signature_bytes, pdf_bytes)
    except (CryptoError, ValueError, TypeError):
        return False


def _holder_and_issuer(certificate: x509.Certificate) -> tuple[str, str]:
    """Return the certificate's (subject, issuer) as RFC 4514 strings (R12.10)."""
    return (
        certificate.subject.rfc4514_string(),
        certificate.issuer.rfc4514_string(),
    )


def _overall_label(checks: dict[str, bool]) -> str:
    """Reduce the per-check map to one overall label by fixed precedence.

    Precedence (see module docstring): tamper > invalid signature > untrusted >
    revoked > expired > valid. Each branch corresponds to exactly one R12
    outcome, and the ordering guarantees each single-condition property test
    (22.1–22.6) resolves to its intended label.
    """
    if not checks[CHECK_DIGEST_MATCH]:
        return LABEL_TAMPERED
    if not checks[CHECK_SIGNATURE_VALID]:
        return LABEL_INVALID_SIGNATURE
    if not checks[CHECK_TRUSTED]:
        return LABEL_UNTRUSTED
    if not checks[CHECK_NOT_REVOKED]:
        return LABEL_REVOKED
    if not checks[CHECK_NOT_EXPIRED]:
        return LABEL_EXPIRED
    return LABEL_VALID


def verify_document(
    db: Session,
    pdf_bytes: bytes,
    sig_envelope: SigInput,
    certificate_pem: str | bytes,
    *,
    now: datetime | None = None,
    settings: Settings | None = None,
) -> VerificationResult:
    """Verify a detached PDF signature and return the full result (R12.1–R12.10).

    Steps, each recorded independently in the per-check map:

    1. Recompute SHA-256 over ``pdf_bytes`` and compare to the envelope's
       ``document_sha256`` (``digest_match``; R12.1, R12.4).
    2. Load the signer certificate, extract its public key, and verify the raw
       signature against ``pdf_bytes`` (``signature_valid``; R12.1). This result
       is recorded regardless of the trust outcome (R12.9).
    3. Trust-chain validation against the Root CA (``trusted``; R12.2, R12.8).
    4. Validity-window check against ``now`` (``not_expired``; R12.6).
    5. CRL membership check by serial (``not_revoked``; R12.7).

    The five booleans are reduced to one overall label by :func:`_overall_label`
    (tamper > invalid signature > untrusted > revoked > expired > valid). The
    returned :class:`VerificationResult` exposes the computed digest, algorithm,
    holder/issuer, validation date, the per-check map, the overall label, and
    the trust-independent ``signature_valid`` boolean (R12.10). ``now`` and
    ``settings`` are injectable for deterministic tests.
    """
    settings = settings or get_settings()
    validation_date = _as_aware_utc(now) if now is not None else datetime.now(
        timezone.utc
    )

    envelope = _as_envelope(sig_envelope)
    cert_pem_bytes = (
        certificate_pem.encode("ascii")
        if isinstance(certificate_pem, str)
        else certificate_pem
    )
    certificate = crypto_service.load_certificate_pem(cert_pem_bytes)

    # (1) Digest match (R12.1, R12.4).
    computed_sha256 = crypto_service.sha256_digest(pdf_bytes).hex()
    digest_match = computed_sha256 == envelope.document_sha256

    # (2) Signature validity, reported separately from trust (R12.1, R12.9).
    signature_valid = _signature_is_valid(certificate, envelope, pdf_bytes)

    # (3) Trust-chain validation against the Root CA (R12.2, R12.8).
    root_pem = ca_service.root_certificate_pem(db, settings)
    root_cert = crypto_service.load_certificate_pem(root_pem.encode("ascii"))
    trusted = _is_trusted_by_root(certificate, root_cert)

    # (4) Validity window (R12.6).
    not_expired = _is_within_validity(certificate, validation_date)

    # (5) CRL membership by serial (R12.7). The serial is taken from the parsed
    #     certificate (canonical lowercase hex), matching the stored form.
    serial_hex = format(certificate.serial_number, "x")
    not_revoked = not certificate_service.is_revoked(db, serial_hex)

    checks: dict[str, bool] = {
        CHECK_DIGEST_MATCH: digest_match,
        CHECK_SIGNATURE_VALID: signature_valid,
        CHECK_TRUSTED: trusted,
        CHECK_NOT_EXPIRED: not_expired,
        CHECK_NOT_REVOKED: not_revoked,
    }

    holder, issuer = _holder_and_issuer(certificate)

    return VerificationResult(
        overall_label=_overall_label(checks),
        signature_valid=signature_valid,
        computed_sha256=computed_sha256,
        signature_algorithm=envelope.algorithm,
        certificate_holder=holder,
        certificate_issuer=issuer,
        certificate_serial=serial_hex,
        validation_date=validation_date,
        checks=checks,
    )


def verify_envelope_input(sig_envelope: SigInput) -> SignatureEnvelope:
    """Public helper to validate/parse a ``.sig`` input before verification.

    Thin wrapper over :func:`_as_envelope` so the endpoint layer (task 23) can
    reject a malformed ``.sig`` with a uniform :class:`SigningError` ahead of
    running the full verification, without importing the private helper.
    """
    return _as_envelope(sig_envelope)


__all__ = [
    "VerificationResult",
    "verify_document",
    "verify_envelope_input",
    "LABEL_VALID",
    "LABEL_TAMPERED",
    "LABEL_INVALID_SIGNATURE",
    "LABEL_EXPIRED",
    "LABEL_REVOKED",
    "LABEL_UNTRUSTED",
    "CHECK_DIGEST_MATCH",
    "CHECK_SIGNATURE_VALID",
    "CHECK_TRUSTED",
    "CHECK_NOT_EXPIRED",
    "CHECK_NOT_REVOKED",
    "SigningError",
]
