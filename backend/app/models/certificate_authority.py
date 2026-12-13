"""Certificate Authority model.

Stores the self-signed root certificate PEM and a *reference* to the encrypted
CA key store (``encrypted_key_ref``) — never the key bytes themselves. The CA
private key lives only in server-side storage encrypted at rest (R5.2); no
private-key column exists here (R6.3, R11.5).
"""

from __future__ import annotations

from datetime import datetime
from typing import TYPE_CHECKING

from sqlalchemy import DateTime, String, Text, func
from sqlalchemy.orm import Mapped, mapped_column, relationship

from app.core.database import Base

if TYPE_CHECKING:
    from app.models.certificate import Certificate


class CertificateAuthority(Base):
    __tablename__ = "certificate_authorities"

    id: Mapped[int] = mapped_column(primary_key=True)
    name: Mapped[str] = mapped_column(String(255), nullable=False)
    root_cert_pem: Mapped[str] = mapped_column(Text, nullable=False)
    # Reference (e.g. filesystem path / key id) to the encrypted CA key store.
    # The encrypted key material itself is NOT stored in the database.
    encrypted_key_ref: Mapped[str] = mapped_column(String(1024), nullable=False)
    created_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), server_default=func.now(), nullable=False
    )

    certificates: Mapped[list["Certificate"]] = relationship(back_populates="ca")
