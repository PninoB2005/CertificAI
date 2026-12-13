"""SQLAlchemy ORM models.

Importing this package registers every model on the shared declarative ``Base``
so Alembic autogeneration and ``Base.metadata`` see the full schema.

No model exposes a private-key column (R6.3, R11.5): the CA table stores only a
reference to the encrypted key store, and user/certificate tables store public
material and metadata only.
"""

from app.core.database import Base
from app.models.ai_alert import AIAlert
from app.models.audit_log import AuditLog
from app.models.certificate import Certificate
from app.models.certificate_authority import CertificateAuthority
from app.models.certificate_request import CertificateRequest
from app.models.digital_signature import DigitalSignature
from app.models.revoked_certificate import RevokedCertificate
from app.models.role import Role
from app.models.user import User
from app.models.verification_record import VerificationRecord

__all__ = [
    "Base",
    "Role",
    "User",
    "CertificateAuthority",
    "CertificateRequest",
    "Certificate",
    "RevokedCertificate",
    "DigitalSignature",
    "VerificationRecord",
    "AuditLog",
    "AIAlert",
]
