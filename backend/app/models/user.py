"""User model.

Stores the account, its single role (R3.1), and the digital-identity fields used
to build certificate subjects (R4.3). Only the password *hash* is stored
(R1.2); no private-key material lives on this table (R6.3, R11.5).
"""

from __future__ import annotations

from datetime import datetime
from typing import TYPE_CHECKING

from sqlalchemy import DateTime, ForeignKey, String, func
from sqlalchemy.orm import Mapped, mapped_column, relationship

from app.core.database import Base

if TYPE_CHECKING:
    from app.models.audit_log import AuditLog
    from app.models.certificate import Certificate
    from app.models.certificate_request import CertificateRequest
    from app.models.digital_signature import DigitalSignature
    from app.models.role import Role
    from app.models.verification_record import VerificationRecord


class User(Base):
    __tablename__ = "users"

    id: Mapped[int] = mapped_column(primary_key=True)
    email: Mapped[str] = mapped_column(String(320), unique=True, nullable=False, index=True)
    name: Mapped[str] = mapped_column(String(255), nullable=False)
    password_hash: Mapped[str] = mapped_column(String(255), nullable=False)
    role_id: Mapped[int] = mapped_column(ForeignKey("roles.id"), nullable=False)

    # Digital-identity fields (R4.3) used to build the certificate subject.
    identity_common_name: Mapped[str | None] = mapped_column(String(255))
    identity_organization: Mapped[str | None] = mapped_column(String(255))
    identity_country: Mapped[str | None] = mapped_column(String(2))

    created_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), server_default=func.now(), nullable=False
    )
    updated_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), server_default=func.now(), onupdate=func.now(), nullable=False
    )

    role: Mapped["Role"] = relationship(back_populates="users")
    certificate_requests: Mapped[list["CertificateRequest"]] = relationship(
        back_populates="user"
    )
    certificates: Mapped[list["Certificate"]] = relationship(back_populates="user")
    digital_signatures: Mapped[list["DigitalSignature"]] = relationship(
        back_populates="user"
    )
    verification_records: Mapped[list["VerificationRecord"]] = relationship(
        back_populates="user"
    )
    audit_logs: Mapped[list["AuditLog"]] = relationship(back_populates="user")
