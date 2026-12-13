"""Profile endpoints: ``GET /me`` and ``PATCH /me`` (R4).

Both routes require an authenticated user (via :func:`get_current_user`, R2.3)
and operate only on that user's own record, so there is no cross-user access to
scope here. ``GET`` returns the safe profile view — name, email, role, and
digital-identity attributes (R4.1) — and never the password hash (R18.3).
``PATCH`` applies editable fields and records a ``profile_updated`` audit entry
(R4.2) through :mod:`app.services.account_service`.

Mounted under ``/api`` by :func:`app.main.create_app`.
"""

from __future__ import annotations

from fastapi import APIRouter, Depends
from sqlalchemy.orm import Session

from app.core.database import get_db
from app.core.deps import get_current_user
from app.models.user import User
from app.schemas.auth import ProfileUpdate, UserRead
from app.services import account_service

router = APIRouter(tags=["profile"])


@router.get("/me", response_model=UserRead)
def read_me(current_user: User = Depends(get_current_user)) -> UserRead:
    """Return the authenticated user's profile and digital identity (R4.1)."""
    return UserRead.from_user(current_user)


@router.patch("/me", response_model=UserRead)
def update_me(
    payload: ProfileUpdate,
    db: Session = Depends(get_db),
    current_user: User = Depends(get_current_user),
) -> UserRead:
    """Update editable profile fields and audit the change (R4.2).

    Only the fields present in the request are changed; the rest are left as-is.
    Email and role are not editable through this endpoint, so identity-defining
    fields cannot be mutated here.
    """
    updated = account_service.update_profile(
        db,
        user=current_user,
        name=payload.name,
        identity_common_name=payload.identity_common_name,
        identity_organization=payload.identity_organization,
        identity_country=payload.identity_country,
    )
    return UserRead.from_user(updated)
