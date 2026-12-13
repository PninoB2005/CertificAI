"""Certificate model.

Holds the issued X.509 certificate and its *public* key only (R6.3, R11.5).
``serial_number`` is globally unique (R6.2).
"""

from __future__ import annotations

from datetime import datetime
from typing import TYPE_CHECKING

from sqlalchemy import DateTime, ForeignKey, String, Text, func
from sqlalchemy.orm import Mapped, mapped_column, relationship

from app.core.database import Base

if TYPE_CHECKING:
    from app.models.certificate_authority import CertificateAuthority
    from app.models.digital_signature import DigitalSignature
    from app.models.revoked_certificate import RevokedCertificate
    from app.models.user import User


class Certificate(Base):
    __tablename__ = "certificates"

    id: Mapped[int] = mapped_column(primary_key=True)
    user_id: Mapped[int] = mapped_column(ForeignKey("users.id"), nullable=False)
    ca_id: Mapped[int] = mapped_column(
        ForeignKey("certificate_authorities.id"), nullable=False
    )
    serial_number: Mapped[str] = mapped_column(
        String(64), unique=True, nullable=False, index=True
    )
    subject: Mapped[str] = mapped_column(String(1024), nullable=False)
    issuer: Mapped[str] = mapped_column(String(1024), nullable=False)
    public_key_pem: Mapped[str] = mapped_column(Text, nullable=False)
    cert_pem: Mapped[str] = mapped_column(Text, nullable=False)
    signature_algorithm: Mapped[str] = mapped_column(String(64), nullable=False)
    issued_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), server_default=func.now(), nullable=False
    )
    expires_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), nullable=False)

    user: Mapped["User"] = relationship(back_populates="certificates")
    ca: Mapped["CertificateAuthority"] = relationship(back_populates="certificates")
    revocation: Mapped["RevokedCertificate | None"] = relationship(
        back_populates="certificate"
    )
    digital_signatures: Mapped[list["DigitalSignature"]] = relationship(
        back_populates="certificate"
    )
