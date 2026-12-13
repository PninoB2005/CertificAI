"""Response schemas for the audit query endpoint (R16.3).

The admin ``GET /api/audit`` endpoint returns a list of audit entries. The response
model mirrors the completeness guarantee of the writer (R16.2): every entry
exposes the event type, timestamp, description, and result, plus the related
user id where one applies (``None`` for anonymous/system events). The audit log
holds no private-key material, so there is nothing to redact here.
"""

from __future__ import annotations

from datetime import datetime

from pydantic import BaseModel, ConfigDict


class AuditEntryRead(BaseModel):
    """A single audit entry as returned to an administrator."""

    model_config = ConfigDict(from_attributes=True)

    id: int
    user_id: int | None
    event_type: str
    description: str
    result: str
    created_at: datetime
