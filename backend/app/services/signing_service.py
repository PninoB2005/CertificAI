"""SigningService — detached PDF signing (R11).

This service turns a PDF, an encrypted PKCS#8 private key, and the signer's
certificate into a *detached* signature package: the original PDF (unchanged),
a ``.sig`` JSON envelope, and the signer's certificate PEM. It never embeds the
signature inside the PDF (R11.4) and never stores or returns the user's private
key (R11.5) — the key lives only for the duration of :func:`sign_document`.

All cryptography is delegated to :mod:`app.services.crypto_service` (R18.4):

* decrypt the supplied encrypted PKCS#8 key with its password (R11.2);
* assert the decrypted key's public key matches the certificate's public key
  (R11.3), using :func:`crypto_service.public_keys_match`;
* compute the SHA-256 digest of the PDF bytes (R11.1); and
* sign with RSA-PSS/SHA-256 or ECDSA/SHA-256 chosen by key type (R11.1).

The ``.sig`` format (design.md "Signature File (`.sig`) format")
----------------------------------------------------------------
A self-describing JSON envelope::

    {
      "version": "1",
      "algorithm": "RSA-PSS-SHA256" | "ECDSA-SHA256",
      "digest_algorithm": "SHA-256",
      "document_sha256": "<hex>",
      "signature": "<base64>",
      "certificate_serial": "<hex serial>",
      "signed_at": "<ISO-8601 UTC>"
    }

The raw signature is produced over the PDF *bytes* via
:func:`crypto_service.sign`, which hashes its input with SHA-256 internally; the
``document_sha256`` field records that same digest in hex so verification can
report the hash and detect tampering independently of the signature check.

Reuse shape (for the sibling property tests and VerificationService)
--------------------------------------------------------------------
The envelope is a frozen dataclass :class:`SignatureEnvelope` with
:meth:`~SignatureEnvelope.to_json` / :func:`parse_envelope` helpers so task 21.2
(key↔cert mismatch, Property 18) and VerificationService (task 22) can build and
parse the ``.sig`` without duplicating the format. :func:`algorithm_for_public_key`
exposes the key-type→algorithm-label mapping used both here and during
verification.
"""

from __future__ import annotations

import base64
import json
from dataclasses import dataclass
from datetime import datetime, timezone

from cryptography import x509
from cryptography.hazmat.primitives.asymmetric import ec, rsa

from app.services import crypto_service
from app.services.crypto_service import CryptoError, SupportedPublicKey

# Envelope constants. ``version`` is a string so the format can evolve without
# changing the field's type; ``digest_algorithm`` is fixed to SHA-256 (R11.1).
ENVELOPE_VERSION = "1"
DIGEST_ALGORITHM = "SHA-256"

# Signature-algorithm labels, keyed by key type. These mirror the scheme
# applied by :func:`crypto_service.sign` (RSA-PSS/SHA-256 for RSA, ECDSA/SHA-256
# for EC) and match the labels CAService stamps on the certificate row.
ALGORITHM_RSA_PSS = "RSA-PSS-SHA256"
ALGORITHM_ECDSA = "ECDSA-SHA256"


class SigningError(Exception):
    """Raised when signing cannot proceed.

    ``code`` lets callers (and the API layer) distinguish the two abort
    conditions the requirements call out without parsing the message:

    * ``"key_decrypt_failed"`` — the supplied password did not decrypt the key
      (R11.2: "private key could not be decrypted").
    * ``"key_cert_mismatch"`` — the key's public key differs from the
      certificate's public key (R11.3: key and certificate do not correspond).
    """

    def __init__(self, message: str, *, code: str) -> None:
        self.code = code
        super().__init__(message)


def algorithm_for_public_key(public_key: SupportedPublicKey) -> str:
    """Return the ``.sig`` algorithm label for a public key's type.

    RSA keys sign with RSA-PSS/SHA-256 and EC keys with ECDSA/SHA-256, matching
    :func:`crypto_service.sign`. An unsupported key type is a programming error
    and raises :class:`app.services.crypto_service.CryptoError`.
    """
    if isinstance(public_key, rsa.RSAPublicKey):
        return ALGORITHM_RSA_PSS
    if isinstance(public_key, ec.EllipticCurvePublicKey):
        return ALGORITHM_ECDSA
    raise CryptoError(f"unsupported public key type: {type(public_key)!r}")


@dataclass(frozen=True)
class SignatureEnvelope:
    """The parsed contents of a ``.sig`` file (design.md envelope).

    Frozen so it can be compared by value and safely shared between the signing
    and verification paths. :meth:`to_json` serializes to the canonical on-disk
    form and :func:`parse_envelope` is its inverse.
    """

    version: str
    algorithm: str
    digest_algorithm: str
    document_sha256: str
    signature: str  # base64-encoded raw signature bytes
    certificate_serial: str
    signed_at: str  # ISO-8601 UTC

    def to_dict(self) -> dict[str, str]:
        """Return the envelope as an ordered plain ``dict`` (field order fixed)."""
        return {
            "version": self.version,
            "algorithm": self.algorithm,
            "digest_algorithm": self.digest_algorithm,
            "document_sha256": self.document_sha256,
            "signature": self.signature,
            "certificate_serial": self.certificate_serial,
            "signed_at": self.signed_at,
        }

    def to_json(self) -> str:
        """Serialize to the canonical ``.sig`` JSON text (2-space indented)."""
        return json.dumps(self.to_dict(), indent=2, sort_keys=False)

    def to_bytes(self) -> bytes:
        """UTF-8 bytes of :meth:`to_json`, i.e. the downloadable ``.sig`` file."""
        return self.to_json().encode("utf-8")

    def signature_bytes(self) -> bytes:
        """Decode the base64 ``signature`` field back to raw signature bytes."""
        return base64.b64decode(self.signature)


def parse_envelope(data: str | bytes) -> SignatureEnvelope:
    """Parse ``.sig`` JSON text/bytes into a :class:`SignatureEnvelope`.

    Raises :class:`SigningError` with code ``"invalid_envelope"`` when the input
    is not JSON or is missing a required field, so VerificationService can treat
    a malformed ``.sig`` uniformly rather than leaking JSON/key errors.
    """
    if isinstance(data, bytes):
        text = data.decode("utf-8", errors="strict")
    else:
        text = data
    try:
        raw = json.loads(text)
    except (json.JSONDecodeError, UnicodeError) as exc:
        raise SigningError(
            "signature file is not valid JSON", code="invalid_envelope"
        ) from exc
    if not isinstance(raw, dict):
        raise SigningError(
            "signature file is not a JSON object", code="invalid_envelope"
        )
    try:
        return SignatureEnvelope(
            version=str(raw["version"]),
            algorithm=str(raw["algorithm"]),
            digest_algorithm=str(raw["digest_algorithm"]),
            document_sha256=str(raw["document_sha256"]),
            signature=str(raw["signature"]),
            certificate_serial=str(raw["certificate_serial"]),
            signed_at=str(raw["signed_at"]),
        )
    except KeyError as exc:
        raise SigningError(
            f"signature file is missing field {exc.args[0]!r}",
            code="invalid_envelope",
        ) from exc


@dataclass(frozen=True)
class SignResult:
    """The downloadable artifacts of a successful signing (R11.4).

    Carries the *original* PDF unchanged, the ``.sig`` envelope (both structured
    and as bytes), and the signer's certificate PEM. There is deliberately no
    private-key field: the key is used and discarded inside
    :func:`sign_document` (R11.5).
    """

    pdf_bytes: bytes
    envelope: SignatureEnvelope
    sig_bytes: bytes
    certificate_pem: str
    document_sha256: str
    algorithm: str


def sign_document(
    pdf_bytes: bytes,
    encrypted_private_key_pem: bytes,
    key_password: str,
    certificate_pem: str | bytes,
) -> SignResult:
    """Produce a detached signature for ``pdf_bytes`` (R11.1–R11.5).

    Steps, in order:

    1. Decrypt the supplied encrypted PKCS#8 key with ``key_password``. On
       failure raise :class:`SigningError` (code ``"key_decrypt_failed"``,
       R11.2) — the private key could not be decrypted.
    2. Assert the decrypted key's public key matches the certificate's public
       key via :func:`crypto_service.public_keys_match`. On mismatch raise
       :class:`SigningError` (code ``"key_cert_mismatch"``, R11.3).
    3. Compute the SHA-256 digest of ``pdf_bytes`` (R11.1) for the envelope's
       ``document_sha256`` field.
    4. Sign the PDF bytes with RSA-PSS/SHA-256 or ECDSA/SHA-256 per key type
       and build the detached ``.sig`` envelope (R11.1, R11.4).

    Returns a :class:`SignResult` exposing the original PDF, the ``.sig``
    envelope/bytes, and the certificate PEM for download. The private key is
    never stored or returned (R11.5).
    """
    cert_pem_bytes = (
        certificate_pem.encode("ascii")
        if isinstance(certificate_pem, str)
        else certificate_pem
    )
    certificate = crypto_service.load_certificate_pem(cert_pem_bytes)

    # (1) Decrypt the supplied private key (R11.2).
    try:
        private_key = crypto_service.decrypt_private_key(
            encrypted_private_key_pem, key_password
        )
    except CryptoError as exc:
        raise SigningError(
            "the private key could not be decrypted", code="key_decrypt_failed"
        ) from exc

    # (2) Assert key <-> certificate correspondence (R11.3; Property 18).
    cert_public_key = certificate.public_key()
    if not crypto_service.public_keys_match(
        private_key.public_key(), cert_public_key
    ):
        raise SigningError(
            "the key and certificate do not correspond", code="key_cert_mismatch"
        )

    # (3) SHA-256 digest of the PDF bytes (R11.1).
    digest_hex = crypto_service.sha256_digest(pdf_bytes).hex()

    # (4) Sign the PDF bytes and assemble the detached envelope (R11.1, R11.4).
    raw_signature = crypto_service.sign(private_key, pdf_bytes)
    algorithm = algorithm_for_public_key(cert_public_key)
    envelope = SignatureEnvelope(
        version=ENVELOPE_VERSION,
        algorithm=algorithm,
        digest_algorithm=DIGEST_ALGORITHM,
        document_sha256=digest_hex,
        signature=base64.b64encode(raw_signature).decode("ascii"),
        certificate_serial=_certificate_serial_hex(certificate),
        signed_at=datetime.now(timezone.utc).isoformat(),
    )

    # The decrypted private key goes out of scope here and is never persisted
    # or returned (R11.5).
    return SignResult(
        pdf_bytes=pdf_bytes,
        envelope=envelope,
        sig_bytes=envelope.to_bytes(),
        certificate_pem=cert_pem_bytes.decode("ascii"),
        document_sha256=digest_hex,
        algorithm=algorithm,
    )


def _certificate_serial_hex(certificate: x509.Certificate) -> str:
    """Return the certificate serial as canonical lowercase hex.

    Matches the form CAService stores on the ``certificates`` row
    (``format(serial, "x")``) so the envelope's ``certificate_serial`` lines up
    with the DB serial and the CRL membership check during verification.
    """
    return format(certificate.serial_number, "x")
