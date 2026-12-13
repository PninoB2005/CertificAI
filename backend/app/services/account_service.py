"""Account orchestration: registration, authentication, and profile (R1, R2, R4).

This service sits above the pure primitives — password hashing/policy
(:mod:`app.core.security`), JWT issue/verify (:mod:`app.services.auth_service`),
and the append-only audit writer (:mod:`app.services.audit_service`) — and wires
them into the stateful account flows the endpoints expose. Keeping the logic
here (rather than inline in the router) lets the integration tests drive the
flows through a session without a live server, and keeps the HTTP layer thin.

Design decisions
----------------
* **Non-enumeration.** :func:`authenticate` returns ``None`` for both an unknown
  email and a wrong password, so the endpoint reports one generic "invalid
  credentials" message (R2.2). To keep the timing of the two paths similar, a
  dummy Argon2 verify runs even when the email is unknown, so an attacker cannot
  distinguish the cases by response time.
* **Digital identity at creation.** Registration seeds the user's digital
  identity (R4.3 inputs) from the submitted name and email: the common name is
  the name and there is no org/country yet (the user fills those in later via
  the profile). This guarantees a freshly registered user already has the
  identity fields an issued certificate's subject is built from.
* **Single role (R3.1).** Registration always assigns the ``user`` role, looked
  up (or created) by name, so every account has exactly one role.
* **Audit on every mutating flow.** Registration, login, logout, and profile
  update each append exactly one audit entry (R1.5, R2.1, R2.4, R4.2). Login
  writes a ``login`` success or failure entry so both outcomes are auditable
  (R16.1).
* **Errors as typed exceptions.** Policy and duplicate-email failures raise
  typed exceptions the router maps to specific 4xx responses, so the service
  stays free of FastAPI/HTTP concerns.
"""

from __future__ import annotations

from dataclasses import dataclass

from sqlalchemy.orm import Session

from app.core.deps import ROLE_USER
from app.core.security import hash_password, password_violations, verify_password
from app.models.role import Role
from app.models.user import User
from app.services import audit_service

# A pre-computed Argon2 hash of a throwaway password. :func:`authenticate` runs
# a verify against this when the email is unknown so the "no such user" and
# "wrong password" paths do comparable work, blunting a timing side channel
# (R2.2 non-enumeration).
_DUMMY_HASH = hash_password("timing-equalizer-not-a-real-password")


class EmailAlreadyInUseError(Exception):
    """Raised when registration uses an email that already belongs to a user (R1.3)."""


class PasswordPolicyError(Exception):
    """Raised when a submitted password violates the password policy (R1.4).

    Carries the human-readable policy clauses so the endpoint can report *the*
    violation rather than a generic message.
    """

    def __init__(self, violations: tuple[str, ...]) -> None:
        self.violations = violations
        super().__init__("password does not meet policy")


@dataclass(frozen=True)
class _IdentitySeed:
    """The digital-identity attributes derived at registration (R4.3 inputs)."""

    common_name: str
    organization: str | None = None
    country: str | None = None


def _get_or_create_role(db: Session, name: str) -> Role:
    """Return the role named ``name``, creating it if the seed is absent.

    The initial migration seeds ``user``/``admin``; creating on demand keeps the
    service usable against a fresh in-memory test database without re-running
    seeds.
    """
    role = db.query(Role).filter(Role.name == name).one_or_none()
    if role is None:
        role = Role(name=name)
        db.add(role)
        db.flush()
    return role


def register_user(
    db: Session,
    *,
    email: str,
    name: str,
    password: str,
) -> User:
    """Create a ``user``-role account with a digital identity (R1.1, R1.3–R1.5).

    Order of checks matters: the password policy is evaluated first so a weak
    password is reported as a policy violation (R1.4) regardless of email
    uniqueness, then the email uniqueness is enforced (R1.3). On success the
    password is stored only as an Argon2 hash (R1.2), the digital identity is
    seeded from name/email (R4.3), and a ``user_registered`` audit entry is
    written (R1.5). The whole operation commits atomically with its audit entry.

    Raises
    ------
    PasswordPolicyError
        If ``password`` violates the policy (R1.4).
    EmailAlreadyInUseError
        If ``email`` already belongs to an existing user (R1.3).
    """
    violations = password_violations(password)
    if violations:
        raise PasswordPolicyError(violations)

    normalized_email = email.strip().lower()
    existing = (
        db.query(User).filter(User.email == normalized_email).one_or_none()
    )
    if existing is not None:
        raise EmailAlreadyInUseError(normalized_email)

    role = _get_or_create_role(db, ROLE_USER)
    identity = _IdentitySeed(common_name=name)
    user = User(
        email=normalized_email,
        name=name,
        password_hash=hash_password(password),
        role_id=role.id,
        identity_common_name=identity.common_name,
        identity_organization=identity.organization,
        identity_country=identity.country,
    )
    db.add(user)
    db.flush()  # assign user.id before the audit entry references it

    audit_service.record_event(
        db,
        event_type=audit_service.EVENT_USER_REGISTERED,
        description=f"User {normalized_email} registered",
        result=audit_service.RESULT_SUCCESS,
        user_id=user.id,
        commit=False,
    )
    db.commit()
    db.refresh(user)
    return user


def authenticate(
    db: Session,
    *,
    email: str,
    password: str,
) -> User | None:
    """Return the user for valid credentials, else ``None`` (R2.1/R2.2).

    A ``login`` audit entry is written for both outcomes (success and failure)
    so every attempt is auditable (R16.1). Returning ``None`` for both an
    unknown email and a wrong password — plus the dummy verify below — keeps the
    failure path non-enumerating (R2.2).
    """
    normalized_email = email.strip().lower()
    user = db.query(User).filter(User.email == normalized_email).one_or_none()

    if user is None:
        # Equalize work against the wrong-password path to avoid a timing oracle.
        verify_password(_DUMMY_HASH, password)
        audit_service.record_event(
            db,
            event_type=audit_service.EVENT_LOGIN,
            description=f"Failed login for {normalized_email}",
            result=audit_service.RESULT_FAILURE,
            user_id=None,
        )
        return None

    if not verify_password(user.password_hash, password):
        audit_service.record_event(
            db,
            event_type=audit_service.EVENT_LOGIN,
            description=f"Failed login for {normalized_email}",
            result=audit_service.RESULT_FAILURE,
            user_id=user.id,
        )
        return None

    audit_service.record_event(
        db,
        event_type=audit_service.EVENT_LOGIN,
        description=f"User {normalized_email} logged in",
        result=audit_service.RESULT_SUCCESS,
        user_id=user.id,
    )
    return user


def record_logout(db: Session, *, user: User) -> None:
    """Write the ``logout`` audit entry for a session end (R2.4).

    Session invalidation itself is client-side (the client drops the JWT); the
    server's responsibility is to record that the logout occurred.
    """
    audit_service.record_event(
        db,
        event_type=audit_service.EVENT_LOGOUT,
        description=f"User {user.email} logged out",
        result=audit_service.RESULT_SUCCESS,
        user_id=user.id,
    )


def update_profile(
    db: Session,
    *,
    user: User,
    name: str | None = None,
    identity_common_name: str | None = None,
    identity_organization: str | None = None,
    identity_country: str | None = None,
) -> User:
    """Apply editable profile changes and audit them (R4.2).

    Only the provided (non-``None``) fields are changed; omitted fields keep
    their current value. A ``profile_updated`` audit entry is written and the
    change commits atomically with it. Email and role are not editable here, so
    identity-defining fields cannot be mutated through this path.
    """
    if name is not None:
        user.name = name
    if identity_common_name is not None:
        user.identity_common_name = identity_common_name
    if identity_organization is not None:
        user.identity_organization = identity_organization
    if identity_country is not None:
        user.identity_country = identity_country

    db.add(user)
    db.flush()
    audit_service.record_event(
        db,
        event_type=audit_service.EVENT_PROFILE_UPDATED,
        description=f"User {user.email} updated their profile",
        result=audit_service.RESULT_SUCCESS,
        user_id=user.id,
        commit=False,
    )
    db.commit()
    db.refresh(user)
    return user
