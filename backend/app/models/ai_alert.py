"""AI alert (R13.2).

Created for medium/high-risk certificate requests with the extracted features
and a human-readable explanation. The AI layer only writes to this table; it has
no access to certificate/signature tables (R13.4).
"""

from __future__ import annotations

from datetime import datetime
from typing import TYPE_CHECKING

from sqlalchemy import DateTime, ForeignKey, String, Text, func
from sqlalchemy.orm import Mapped, mapped_column, relationship

from app.core.database import Base

if TYPE_CHECKING:
    from app.models.certificate_request import CertificateRequest


class AIAlert(Base):
    __tablename__ = "ai_alerts"

    id: Mapped[int] = mapped_column(primary_key=True)
    request_id: Mapped[int] = mapped_column(
        ForeignKey("certificate_requests.id"), nullable=False
    )
    risk_level: Mapped[str] = mapped_column(String(16), nullable=False)
    features_json: Mapped[str] = mapped_column(Text, nullable=False)
    explanation: Mapped[str] = mapped_column(Text, nullable=False)
    created_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), server_default=func.now(), nullable=False
    )

    request: Mapped["CertificateRequest"] = relationship(back_populates="ai_alert")
