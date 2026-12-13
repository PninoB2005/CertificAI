"""Dashboard endpoints (R14, R15).

Exposes the two aggregation endpoints the dashboards consume:

* ``GET /api/dashboard/admin`` (admin-only) — platform-wide counts, chart
  series, and a recent-activity feed sourced from the audit log (R14.1–R14.3).
  Access is gated by :func:`require_admin` (``app/core/deps.py``): an
  authenticated admin receives the payload, a non-admin is denied with 403
  (R3.2), and an unauthenticated caller with 401.
* ``GET /api/dashboard/me`` (any authenticated user) — the caller's own
  certificates, valid-certificate count, signed documents, latest verifications,
  and a recent-activity feed limited to that user's events (R15.1, R15.2). The
  feed and every list are ownership-scoped in
  :mod:`app.services.dashboard_service`, so one user never sees another's data.

The router owns its ``APIRouter`` and relies only on the database session and
the shared RBAC dependencies, plus the dashboard aggregation service. It is
mounted under ``/api`` from :func:`app.main.create_app`, so the full paths are
``/api/dashboard/admin`` and ``/api/dashboard/me`` — consistent with every other
endpoint (design.md: all REST endpoints live under ``/api``).
"""

from __future__ import annotations

from fastapi import APIRouter, Depends
from sqlalchemy.orm import Session

from app.core.database import get_db
from app.core.deps import get_current_user, require_admin
from app.models.user import User
from app.schemas.dashboard import AdminDashboardResponse, UserDashboardResponse
from app.services import dashboard_service

router = APIRouter(tags=["dashboard"])


@router.get("/dashboard/admin", response_model=AdminDashboardResponse)
def admin_dashboard(
    db: Session = Depends(get_db),
    _admin: User = Depends(require_admin),
) -> AdminDashboardResponse:
    """Return the platform-wide admin dashboard payload (R14).

    Access is restricted to admins by :func:`require_admin`; non-admins are
    rejected with 403 before this body runs (R3.2). Certificate status counts
    respect the ``revoked > expired > valid`` precedence because they are derived
    from the CertificateService status logic (R7.3).
    """
    overview = dashboard_service.admin_overview(db)
    return AdminDashboardResponse.from_overview(overview)


@router.get("/dashboard/me", response_model=UserDashboardResponse)
def my_dashboard(
    db: Session = Depends(get_db),
    current_user: User = Depends(get_current_user),
) -> UserDashboardResponse:
    """Return the authenticated user's own dashboard payload (R15.1, R15.2).

    Every list — certificates, signed documents, latest verifications, and the
    recent-activity feed — is scoped to ``current_user`` in the aggregation
    service, so the response contains only the caller's data.
    """
    overview = dashboard_service.user_overview(db, current_user)
    return UserDashboardResponse.from_overview(overview)
