"""Admin AI alerts query endpoint (R13.5).

Exposes ``GET /api/ai/alerts`` for administrators to review the AI alerts raised
for elevated-risk certificate requests from the administration AI page
(frontend task 28). The route is gated by :func:`require_admin`
(``app/core/deps.py``): an authenticated admin receives the alerts, a non-admin
is denied with a 403 authorization error (R13.5), and an unauthenticated caller
with a 401 — all enforced by the shared dependency rather than re-implemented
here.

The router is self-contained: it owns its ``APIRouter`` and relies only on the
database session and RBAC dependencies, plus the :mod:`app.services.alert_service`
read helper. It is mounted under ``/api`` from ``app.main`` so the full path is
``/api/ai/alerts``, consistent with every other endpoint (design.md: all REST
endpoints live under ``/api``).
"""

from __future__ import annotations

from fastapi import APIRouter, Depends, Query
from sqlalchemy.orm import Session

from app.core.database import get_db
from app.core.deps import require_admin
from app.models.user import User
from app.schemas.ai_alert import AIAlertListResponse, AIAlertRead
from app.services import alert_service

router = APIRouter(tags=["ai"])


@router.get("/ai/alerts", response_model=AIAlertListResponse)
def list_ai_alerts(
    limit: int = Query(default=100, ge=1, le=500),
    offset: int = Query(default=0, ge=0),
    db: Session = Depends(get_db),
    _admin: User = Depends(require_admin),
) -> AIAlertListResponse:
    """Return AI alerts, most recent first, for an administrator (R13.5).

    Access is restricted to admins by :func:`require_admin`; non-admins are
    rejected before this body runs (R13.5). Each alert carries its risk level,
    explanation, and scored features for the admin AI page. ``limit``/``offset``
    provide simple bounded pagination over the alerts.
    """
    alerts = alert_service.list_alerts(db, limit=limit, offset=offset)
    return AIAlertListResponse(
        alerts=[AIAlertRead.from_alert(alert) for alert in alerts]
    )
