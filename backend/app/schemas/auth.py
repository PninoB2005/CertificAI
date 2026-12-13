"""Request/response schemas for authentication and profile (R1, R2, R4).

Request bodies derive from :class:`app.schemas.base.RequestModel` so the strict,
uniform validation policy (R18.1) applies at the API boundary: unknown fields
are rejected, strings are whitespace-trimmed, and a malformed body is turned
into a 422 before any handler/service/DB code runs.

Response models are plain :class:`pydantic.BaseModel` serializers that expose
only safe fields. Crucially, no response here carries ``password_hash`` or any
other secret (R18.3): the user serializer lists its fields explicitly, so a
hash can never leak even if the ORM object is passed in whole.
"""

from __future__ import annotations

from typing import Annotated

from pydantic import BaseModel, ConfigDict, Field, StringConstraints

from app.schemas.base import RequestModel

# A pragmatic email constraint. The full ``EmailStr`` type depends on the
# optional ``email-validator`` package, which is not a declared dependency; a
# bounded pattern (one ``@``, a dotted domain, no whitespace) keeps email
# validation at the schema boundary (R18.1) without pulling in an extra library.
# The service additionally normalizes case/whitespace before use.
_EMAIL_PATTERN = r"^[^@\s]+@[^@\s]+\.[^@\s]+$"
EmailField = Annotated[
    str,
    StringConstraints(
        strip_whitespace=True,
        min_length=3,
        max_length=320,
        pattern=_EMAIL_PATTERN,
    ),
]

# Password bounds mirror the policy in ``app.core.security`` (R1.4/R6.5). The
# authoritative policy check still runs in the service; these bounds keep the
# schema honest and the OpenAPI contract informative without duplicating the
# full rule set here.
_PASSWORD_MIN = 1  # real strength is enforced by the policy validator
_PASSWORD_MAX = 128


class RegisterRequest(RequestModel):
    """Registration payload (R1.1).

    ``email`` is validated as an address; ``name`` must be non-empty. The
    password is accepted as a bounded string here and checked against the full
    password policy by the service so the response can report *the* policy
    violation (R1.4) rather than a generic schema error.
    """

    email: EmailField
    name: str = Field(min_length=1, max_length=255)
    password: str = Field(min_length=_PASSWORD_MIN, max_length=_PASSWORD_MAX)


class LoginRequest(RequestModel):
    """Login payload (R2.1/R2.2)."""

    email: EmailField
    password: str = Field(min_length=1, max_length=_PASSWORD_MAX)


class RecoverRequest(RequestModel):
    """Password-recovery payload (R2.5).

    Only the email is needed; the response is deliberately identical whether or
    not the address belongs to a registered user (non-enumerating).
    """

    email: EmailField


class ProfileUpdate(RequestModel):
    """Editable profile fields (R4.2).

    Every field is optional so a client can patch any subset. Email and role are
    intentionally *not* here: the digital-identity attributes and display name
    are the editable surface, while identity-defining fields stay fixed.
    """

    name: str | None = Field(default=None, min_length=1, max_length=255)
    identity_common_name: str | None = Field(default=None, max_length=255)
    identity_organization: str | None = Field(default=None, max_length=255)
    identity_country: str | None = Field(default=None, min_length=2, max_length=2)


class DigitalIdentityRead(BaseModel):
    """The digital-identity attributes embedded into issued certificates (R4.3)."""

    model_config = ConfigDict(from_attributes=True)

    common_name: str | None
    organization: str | None
    country: str | None


class UserRead(BaseModel):
    """Public view of a user account (R4.1).

    Fields are listed explicitly rather than mirrored from the ORM object so
    ``password_hash`` (and any future secret column) can never be serialized
    into a response (R18.3). The role is flattened to its name and the identity
    attributes are nested under ``identity``.
    """

    id: int
    email: str
    name: str
    role: str
    identity: DigitalIdentityRead

    @classmethod
    def from_user(cls, user) -> "UserRead":  # noqa: ANN001 - ORM User
        """Build a safe view from an ORM ``User`` without exposing the hash."""
        role_name = user.role.name if user.role is not None else ""
        return cls(
            id=user.id,
            email=user.email,
            name=user.name,
            role=role_name,
            identity=DigitalIdentityRead(
                common_name=user.identity_common_name,
                organization=user.identity_organization,
                country=user.identity_country,
            ),
        )


class RegisterResponse(BaseModel):
    """Response to a successful registration (R1.1)."""

    user: UserRead


class TokenResponse(BaseModel):
    """Issued JWT for an authenticated session (R2.1)."""

    access_token: str
    token_type: str = "bearer"
    user: UserRead


class MessageResponse(BaseModel):
    """A simple, information-neutral message (used by logout and recovery)."""

    detail: str
