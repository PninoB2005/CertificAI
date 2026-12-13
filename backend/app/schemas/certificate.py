"""Response serializers for certificates (R5.2, R6.3, R8.2, R11.5).

These are *response* models: plain :class:`pydantic.BaseModel` serializers that
expose only the public, safe surface of an issued certificate. They deliberately
never carry any private-key material.

The central security invariant (design "Overview") is that private keys never
leave the server: the CA private key stays encrypted at rest and is never
serialized (R5.2), and a user's private key is streamed once as an encrypted
PKCS#8 file and never persisted (R6.3, R11.5). A certificate *download* likewise
must never include key material (R8.2).

This module is the serializer half of that invariant. Every field a certificate
response can carry is enumerated explicitly below — ``public_key_pem`` and
``cert_pem`` are public artifacts, and there is no field (and no code path that
could add one) for a private key. Building a view from an ORM ``Certificate``
goes through :meth:`CertificateRead.from_certificate`, which reads only the
whitelisted public columns, so even if an ORM object grew a stray attribute it
could not leak through this serializer.

``status`` (``valid`` | ``expired`` | ``revoked``) is computed by the
CertificateService and passed in by the caller; it is part of the public view
(R7.1) and carries no secret.
"""

from __future__ import annotations

from datetime import datetime
from typing import Literal

from pydantic import BaseModel, Field

from app.schemas.base import RequestModel

# Supported user key algorithms for a certificate request (R6). The CryptoService
# generates RSA-2048 or EC-P256 key pairs; the request may choose either, and the
# default mirrors the CA's own RSA default.
KeyAlgorithm = Literal["rsa", "ec"]
_DEFAULT_KEY_ALGORITHM: KeyAlgorithm = "rsa"

# The three certificate-status values (R7.3). Status precedence
# (revoked > expired > valid) is computed by the CertificateService; the
# serializer only reports the already-computed value.
CertificateStatus = Literal["valid", "expired", "revoked"]


class CertificateRead(BaseModel):
    """Public view of an issued certificate (R7.1, R8.2).

    Fields are enumerated explicitly rather than mirrored from the ORM row so no
    non-public column can ever reach a response. There is intentionally no
    ``private_key`` / ``encrypted_key`` / ``key`` field here: user private keys
    are never persisted (R6.3, R11.5) and the CA key is never serialized (R5.2),
    so the response surface simply has nowhere to put private-key material.

    ``public_key_pem`` and ``cert_pem`` are *public* artifacts (the subject's
    public key and the signed X.509 certificate) and are safe to return.
    """

    id: int
    serial_number: str
    subject: str
    issuer: str
    public_key_pem: str
    cert_pem: str
    signature_algorithm: str
    issued_at: datetime
    expires_at: datetime
    status: CertificateStatus

    @classmethod
    def from_certificate(
        cls, certificate, status: CertificateStatus
    ) -> "CertificateRead":  # noqa: ANN001 - ORM Certificate
        """Build a safe view from an ORM ``Certificate`` plus a computed status.

        Only the whitelisted public columns are read. ``status`` is supplied by
        the caller (CertificateService) because status precedence depends on the
        CRL and the current time, which the serializer does not own.
        """
        return cls(
            id=certificate.id,
            serial_number=certificate.serial_number,
            subject=certificate.subject,
            issuer=certificate.issuer,
            public_key_pem=certificate.public_key_pem,
            cert_pem=certificate.cert_pem,
            signature_algorithm=certificate.signature_algorithm,
            issued_at=certificate.issued_at,
            expires_at=certificate.expires_at,
            status=status,
        )


class CertificateListResponse(BaseModel):
    """A list of certificate views (certificates listing, R7.1/R7.4)."""

    certificates: list[CertificateRead]


# --- Certificate request (R6) ------------------------------------------------


class CertificateRequestCreate(RequestModel):
    """Payload for ``POST /certificates/request`` (R6).

    ``key_password`` is the key-protection password the server uses to encrypt
    the generated PKCS#8 private key for the one-time download (R6.3). It is
    validated against the same password policy as account passwords (R6.5); the
    schema only bounds its length, the authoritative policy check runs in the
    endpoint so the response can report *the* policy violation.

    ``key_algorithm`` selects the user key-pair algorithm (RSA-2048 or EC-P256),
    defaulting to RSA.
    """

    key_password: str = Field(min_length=1, max_length=128)
    key_algorithm: KeyAlgorithm = _DEFAULT_KEY_ALGORITHM


class CertificateIssueResponse(BaseModel):
    """Response to a successful certificate request (R6.3, R6.4).

    Carries the public certificate view plus the *one-time* encrypted PKCS#8
    private key. The private key is never persisted server-side (R6.3); it is
    returned exactly once here for the user to download and store themselves.
    ``risk_level`` surfaces the AI risk assessment computed before issuance (R6).
    """

    certificate: CertificateRead
    encrypted_private_key: str
    risk_level: str
