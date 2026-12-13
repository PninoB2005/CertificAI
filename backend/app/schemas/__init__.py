"""Pydantic request/response schemas.

Response serializers exclude all private-key material (R5.2, R6.3, R8.2, R11.5).

The user response view (:class:`app.schemas.auth.UserRead`) and the certificate
response views (:class:`app.schemas.certificate.CertificateRead` and
:class:`app.schemas.certificate.CertificateListResponse`) enumerate their public
fields explicitly, so no secret column (``password_hash``) and no private-key
material can ever be serialized into a response.

All inbound request bodies derive from :class:`app.schemas.base.RequestModel`,
which applies the strict, uniform validation policy that backs R18.1 (reject
malformed input at the API boundary before processing).
"""

from app.schemas.ai_alert import AIAlertListResponse, AIAlertRead
from app.schemas.auth import DigitalIdentityRead, UserRead
from app.schemas.base import RequestModel
from app.schemas.certificate import (
    CertificateIssueResponse,
    CertificateListResponse,
    CertificateRead,
    CertificateRequestCreate,
    CertificateStatus,
)

__all__ = [
    "RequestModel",
    "UserRead",
    "DigitalIdentityRead",
    "CertificateRead",
    "CertificateListResponse",
    "CertificateStatus",
    "CertificateRequestCreate",
    "CertificateIssueResponse",
    "AIAlertRead",
    "AIAlertListResponse",
]
