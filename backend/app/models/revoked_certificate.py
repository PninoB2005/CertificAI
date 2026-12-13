"""Revoked certificate model (CRL membership, R10).

Serial-based membership drives revocation status (R7.3, R10.4); the serial is
unique so a certificate appears at most once in the CRL (R10.5).
"""

from __future__ import annotations

from datetime import datetime
from typing import TYPE_CHECKING

from sqlalchemy import DateTime, ForeignKey, String, func
from sqlalchemy.orm import Mapped, mapped_column, relationship

from app.core.database import Base

if TYPE_CHECKING:
    from app.models.certificate import Certificate


class RevokedCertificate(Base):
    __tablename__ = "revoked_certificates"

    id: Mapped[int] = mapped_column(primary_key=True)
    certificate_id: Mapped[int] = mapped_column(
        ForeignKey("certificates.id"), nullable=False
    )
    serial_number: Mapped[str] = mapped_column(
        String(64), unique=True, nullable=False, index=True
    )
    revoked_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), server_default=func.now(), nullable=False
    )
    reason: Mapped[str | None] = mapped_column(String(255))

    certificate: Mapped["Certificate"] = relationship(back_populates="revocation")
