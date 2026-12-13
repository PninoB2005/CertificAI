"""Digital signature record (R11).

Records that a user signed a document with a given certificate. Only the
document digest and metadata are stored — never the document itself nor any
private key (R11.5).
"""

from __future__ import annotations

from datetime import datetime
from typing import TYPE_CHECKING

from sqlalchemy import DateTime, ForeignKey, String, func
from sqlalchemy.orm import Mapped, mapped_column, relationship

from app.core.database import Base

if TYPE_CHECKING:
    from app.models.certificate import Certificate
    from app.models.user import User


class DigitalSignature(Base):
    __tablename__ = "digital_signatures"

    id: Mapped[int] = mapped_column(primary_key=True)
    user_id: Mapped[int] = mapped_column(ForeignKey("users.id"), nullable=False)
    certificate_id: Mapped[int] = mapped_column(
        ForeignKey("certificates.id"), nullable=False
    )
    document_sha256: Mapped[str] = mapped_column(String(64), nullable=False)
    algorithm: Mapped[str] = mapped_column(String(64), nullable=False)
    signed_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), server_default=func.now(), nullable=False
    )

    user: Mapped["User"] = relationship(back_populates="digital_signatures")
    certificate: Mapped["Certificate"] = relationship(
        back_populates="digital_signatures"
    )
