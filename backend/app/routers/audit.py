"""Admin audit-log query endpoint (R16.3, R16.4).

Exposes ``GET /api/audit`` for administrators to query the append-only audit trail
from the administration panel. The route is gated by :func:`require_admin`
(``app/core/deps.py``): an authenticated admin receives the entries, while a
non-admin is denied with a 403 authorization error (R16.4) and an unauthenticated
caller with a 401 — both enforced by the shared dependency rather than
re-implemented here.

The router is self-contained: it owns its ``APIRouter`` and relies only on the
already-landed database session and RBAC dependencies, so it does not conflict
with routers added by parallel tasks. It is included from ``app.main``.
"""

from __future__ import annotations

from fastapi import APIRouter, Depends, Query
from sqlalchemy.orm import Session

from app.core.database import get_db
from app.core.deps import require_admin
from app.models.user import User
from app.schemas.audit import AuditEntryRead
from app.services import audit_service

router = APIRouter(tags=["audit"])


@router.get("/audit", response_model=list[AuditEntryRead])
def query_audit_logs(
    limit: int = Query(default=100, ge=1, le=500),
    offset: int = Query(default=0, ge=0),
    db: Session = Depends(get_db),
    _admin: User = Depends(require_admin),
) -> list[AuditEntryRead]:
    """Return audit entries, most recent first, for an administrator (R16.3).

    Access is restricted to admins by :func:`require_admin`; non-admins are
    rejected before this body runs (R16.4). ``limit``/``offset`` provide simple
    bounded pagination over the trail.
    """
    entries = audit_service.list_events(db, limit=limit, offset=offset)
    return [AuditEntryRead.model_validate(entry) for entry in entries]
