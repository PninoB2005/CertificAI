"""Authentication endpoints: register, login, logout, recovery (R1, R2).

These routes are the HTTP face of :mod:`app.services.account_service`. The
router stays thin: it validates input via the request schemas (R18.1), delegates
the stateful work to the service, and maps the service's typed exceptions to the
error contract in the design (409 for duplicate email, 422 for policy violation,
401 for invalid credentials).

All paths are mounted under ``/api`` (see :func:`app.main.create_app`). Login
issues a JWT via the pure auth service; the signing secret comes from injectable
:class:`~app.core.config.Settings`, so tests can supply a deterministic secret
via a dependency override rather than the ambient environment.
"""

from __future__ import annotations

from fastapi import APIRouter, Depends, HTTPException, status
from sqlalchemy.orm import Session

from app.core.config import Settings, get_settings
from app.core.database import get_db
from app.core.deps import ROLE_USER, get_current_user
from app.models.user import User
from app.schemas.auth import (
    LoginRequest,
    MessageResponse,
    RecoverRequest,
    RegisterRequest,
    RegisterResponse,
    TokenResponse,
    UserRead,
)
from app.services import account_service
from app.services.auth_service import create_access_token

router = APIRouter(prefix="/auth", tags=["auth"])

# One neutral recovery message, returned whether or not the email is registered,
# so the response cannot be used to enumerate accounts (R2.5).
_RECOVERY_MESSAGE = (
    "If an account exists for that email, recovery instructions have been sent."
)


@router.post(
    "/register",
    response_model=RegisterResponse,
    status_code=status.HTTP_201_CREATED,
)
def register(
    payload: RegisterRequest,
    db: Session = Depends(get_db),
) -> RegisterResponse:
    """Register a new ``user``-role account with a digital identity (R1).

    A weak password is reported as a 422 policy violation (R1.4); a
    duplicate email is reported as a 409 (R1.3). On success the account is
    created, a ``user_registered`` audit entry is written (R1.5), and the safe
    user view (no password hash) is returned.
    """
    try:
        user = account_service.register_user(
            db,
            email=str(payload.email),
            name=payload.name,
            password=payload.password,
        )
    except account_service.PasswordPolicyError as exc:
        raise HTTPException(
            status_code=status.HTTP_422_UNPROCESSABLE_ENTITY,
            detail={
                "message": "Password does not meet the policy",
                "violations": list(exc.violations),
            },
        ) from exc
    except account_service.EmailAlreadyInUseError as exc:
        raise HTTPException(
            status_code=status.HTTP_409_CONFLICT,
            detail="Email is already in use",
        ) from exc

    return RegisterResponse(user=UserRead.from_user(user))


@router.post("/login", response_model=TokenResponse)
def login(
    payload: LoginRequest,
    db: Session = Depends(get_db),
    settings: Settings = Depends(get_settings),
) -> TokenResponse:
    """Authenticate and issue a JWT for valid credentials (R2.1/R2.2).

    Invalid credentials (unknown email or wrong password, indistinguishably) are
    rejected with 401 and no token (R2.2). A successful login issues a signed
    JWT and a ``login`` audit entry is recorded by the service (R2.1).
    """
    user = account_service.authenticate(
        db, email=str(payload.email), password=payload.password
    )
    if user is None:
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Invalid email or password",
        )

    role_name = user.role.name if user.role is not None else ROLE_USER
    token = create_access_token(
        subject=user.id, role=role_name, settings=settings
    )
    return TokenResponse(access_token=token, user=UserRead.from_user(user))


@router.post("/logout", response_model=MessageResponse)
def logout(
    db: Session = Depends(get_db),
    current_user: User = Depends(get_current_user),
) -> MessageResponse:
    """End the session and record a ``logout`` audit entry (R2.4).

    The JWT is stateless, so invalidation is the client's responsibility (drop
    the token); the server records the logout for the audit trail.
    """
    account_service.record_logout(db, user=current_user)
    return MessageResponse(detail="Logged out")


@router.post("/recover", response_model=MessageResponse)
def recover(
    payload: RecoverRequest,
    db: Session = Depends(get_db),
) -> MessageResponse:
    """Initiate password recovery without revealing whether the email exists (R2.5).

    The response is identical for a registered and an unregistered email, so the
    endpoint cannot be used to enumerate accounts. (The actual delivery of a
    recovery flow is out of scope here; the non-enumerating contract is what R2.5
    requires and what this endpoint guarantees.)
    """
    del payload, db  # intentionally unused: the response must not vary by email
    return MessageResponse(detail=_RECOVERY_MESSAGE)
