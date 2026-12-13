"""FastAPI authentication/authorization dependencies and RBAC helpers.

This module turns a verified JWT (see :mod:`app.services.auth_service`) into an
authenticated :class:`~app.models.user.User`, and layers role-based access
control on top (R3.1–R3.4):

* :func:`get_current_user` — resolve the bearer token to the current user, or
  raise 401 for any missing/invalid/expired token (R2.3).
* :func:`require_admin` — admit only users whose single role (R3.1) is
  ``admin``; deny everyone else with 403 (R3.2, R3.3).
* :func:`is_admin` / :func:`scope_to_owner` — pure, database-light helpers that
  express ownership scoping (R3.4) so a non-admin only ever sees their own
  resources. These are written as plain functions (not FastAPI dependencies) so
  services *and* the property tests for single-role, authorization monotonicity,
  and ownership isolation (Properties 4–6) can import them directly.

The RBAC decisions are intentionally small, total functions over
``(role, owner_id, requester_id)`` so they can be exhaustively property-tested
without a running server.
"""

from __future__ import annotations

from collections.abc import Iterable
from typing import TypeVar

from fastapi import Depends, HTTPException, status
from fastapi.security import HTTPAuthorizationCredentials, HTTPBearer
from sqlalchemy.orm import Session

from app.core.database import get_db
from app.models.user import User
from app.services.auth_service import InvalidTokenError, verify_token

# Role names (R3.1). The system assigns every user exactly one of these.
ROLE_USER = "user"
ROLE_ADMIN = "admin"

# ``auto_error=False`` lets us raise our own 401 with a ``WWW-Authenticate``
# header and a consistent message instead of FastAPI's default 403 for a
# missing Authorization header.
_bearer_scheme = HTTPBearer(auto_error=False)

_CREDENTIALS_EXCEPTION = HTTPException(
    status_code=status.HTTP_401_UNAUTHORIZED,
    detail="Could not validate credentials",
    headers={"WWW-Authenticate": "Bearer"},
)


# --- Pure RBAC helpers (importable by services and property tests) -----------


def is_admin(role: str | None) -> bool:
    """Return ``True`` iff ``role`` is the admin role (R3.2, R3.3).

    Total over arbitrary input: any value other than exactly ``"admin"``
    (including ``None`` or an unknown role string) is treated as non-admin, so
    the default stance is least privilege.
    """
    return role == ROLE_ADMIN


def can_access_resource(
    *, role: str | None, requester_id: int, owner_id: int
) -> bool:
    """Decide whether ``requester_id`` may access a resource owned by ``owner_id``.

    The rule (R3.4) is: an admin may access any resource; a non-admin may access
    only resources they own. This is the atomic decision underlying ownership
    isolation (Property 6) and the per-resource half of authorization
    monotonicity (Property 5).
    """
    if is_admin(role):
        return True
    return requester_id == owner_id


T = TypeVar("T")


def scope_to_owner(
    resources: Iterable[T],
    *,
    role: str | None,
    requester_id: int,
    owner_of,
) -> list[T]:
    """Filter ``resources`` to those the requester may see (R3.4).

    ``owner_of`` extracts the owning user id from a resource (e.g.
    ``lambda c: c.user_id``). An admin receives every resource unchanged; a
    non-admin receives only resources whose owner is the requester. The result
    preserves input order so callers keep any ordering they established
    (e.g. history ordering).
    """
    if is_admin(role):
        return list(resources)
    return [r for r in resources if owner_of(r) == requester_id]


# --- FastAPI dependencies -----------------------------------------------------


def get_current_user(
    credentials: HTTPAuthorizationCredentials | None = Depends(_bearer_scheme),
    db: Session = Depends(get_db),
) -> User:
    """Resolve the bearer token to the authenticated :class:`User` (R2.3).

    Raises 401 when the ``Authorization: Bearer`` header is absent, or when the
    token fails verification for any reason (tampered signature, expiry,
    malformed, missing claims), or when the subject no longer maps to a user.
    """
    if credentials is None or not credentials.credentials:
        raise _CREDENTIALS_EXCEPTION
    try:
        claims = verify_token(credentials.credentials)
    except InvalidTokenError as exc:
        raise _CREDENTIALS_EXCEPTION from exc

    try:
        user_id = int(claims.subject)
    except (TypeError, ValueError) as exc:
        raise _CREDENTIALS_EXCEPTION from exc

    user = db.get(User, user_id)
    if user is None:
        raise _CREDENTIALS_EXCEPTION
    return user


def require_admin(current_user: User = Depends(get_current_user)) -> User:
    """Admit only administrators; deny everyone else with 403 (R3.2, R3.3).

    The role is read from the authoritative user record (``current_user.role``),
    not merely trusted from the token claim, so a stale or forged role claim
    cannot escalate privilege.
    """
    role_name = current_user.role.name if current_user.role is not None else None
    if not is_admin(role_name):
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail="Administrator privileges required",
        )
    return current_user
