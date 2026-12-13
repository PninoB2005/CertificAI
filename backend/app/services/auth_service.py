"""JWT authentication service.

This module owns the JWT half of the ``AuthService`` described in the design:
*issue* a signed access token for an authenticated principal and *verify* a
presented token back into a principal. It is deliberately free of any FastAPI
or database dependency so it can be unit- and property-tested in isolation
(Property 3: JWT integrity and expiry) and reused by the FastAPI dependencies in
``app/core/deps.py``.

Design decisions
----------------
* Tokens are signed with the HS256 (or configured) algorithm using the
  ``jwt_secret`` from :class:`app.core.config.Settings` (R2.1, R2.3). Secrets are
  never embedded in source (R18.3); they are read from settings, which read the
  environment.
* The token carries the standard registered claims ``sub`` (the user id),
  ``exp`` (expiry), ``iat`` (issued-at), plus a non-standard ``role`` claim so
  the RBAC dependencies can authorize without a second database round trip. The
  role in the token is only a hint; authoritative role checks still load the
  user, but carrying it keeps the token self-describing.
* :func:`verify_token` is *total with respect to validity*: it never raises for
  an invalid, tampered, malformed, or expired token. Instead it raises exactly
  one typed exception, :class:`InvalidTokenError`, that callers translate into a
  401. This makes the integrity/expiry property easy to state: verification
  succeeds for a freshly issued, untampered token and fails for every tampered
  or expired one.
"""

from __future__ import annotations

from dataclasses import dataclass
from datetime import datetime, timedelta, timezone

from jose import JWTError, jwt

from app.core.config import Settings, get_settings


class InvalidTokenError(Exception):
    """Raised when a presented token is missing, malformed, tampered, or expired.

    A single exception type covers every verification failure so callers (the
    FastAPI current-user dependency) can map all of them uniformly to HTTP 401
    (R2.3) without inspecting the underlying cause.
    """


@dataclass(frozen=True)
class TokenClaims:
    """The authenticated principal recovered from a verified token.

    ``subject`` is the user id as a string (the JWT ``sub`` claim, which the
    spec keeps as a string per RFC 7519). ``role`` is the role name carried in
    the token. ``issued_at`` and ``expires_at`` are timezone-aware UTC datetimes
    reconstructed from the numeric ``iat``/``exp`` claims.
    """

    subject: str
    role: str
    issued_at: datetime
    expires_at: datetime


def _utcnow() -> datetime:
    """Return the current UTC time as a timezone-aware datetime.

    Isolated so tests can reason about expiry without patching the clock inside
    the signing/verifying logic.
    """
    return datetime.now(timezone.utc)


def create_access_token(
    *,
    subject: str | int,
    role: str,
    settings: Settings | None = None,
    expires_delta: timedelta | None = None,
    now: datetime | None = None,
) -> str:
    """Issue a signed JWT access token for ``subject`` with ``role`` (R2.1).

    Parameters
    ----------
    subject:
        The principal identifier (user id). Coerced to ``str`` for the ``sub``
        claim per the JWT spec.
    role:
        The principal's role name (``user`` or ``admin``), stored in the
        ``role`` claim for the RBAC dependencies.
    settings:
        Application settings providing the signing secret, algorithm, and
        default expiry. Defaults to the cached :func:`get_settings`.
    expires_delta:
        Optional explicit lifetime. When omitted, ``jwt_expire_minutes`` from
        settings is used. Exposed primarily so the property test can drive both
        pre- and post-expiry scenarios deterministically.
    now:
        Optional issue time (timezone-aware). Defaults to the current UTC time.
        Exposed for the same deterministic-testing reason.

    Returns
    -------
    str
        The compact-serialized, signed JWT.
    """
    settings = settings or get_settings()
    issued_at = now or _utcnow()
    if issued_at.tzinfo is None:
        issued_at = issued_at.replace(tzinfo=timezone.utc)
    lifetime = (
        expires_delta
        if expires_delta is not None
        else timedelta(minutes=settings.jwt_expire_minutes)
    )
    expires_at = issued_at + lifetime

    claims = {
        "sub": str(subject),
        "role": role,
        "iat": int(issued_at.timestamp()),
        "exp": int(expires_at.timestamp()),
    }
    return jwt.encode(claims, settings.jwt_secret, algorithm=settings.jwt_algorithm)


def verify_token(
    token: str,
    *,
    settings: Settings | None = None,
) -> TokenClaims:
    """Verify ``token`` and return its claims, or raise :class:`InvalidTokenError`.

    Verification checks the signature against ``jwt_secret`` and enforces the
    ``exp`` claim (R2.3). Any failure — bad signature (tampered token), expired
    token, malformed string, wrong algorithm, or missing required claims — is
    surfaced as :class:`InvalidTokenError` and never as a library-specific or
    unexpected exception. This single, total failure mode is what Property 3
    relies on.
    """
    settings = settings or get_settings()
    if not isinstance(token, str) or not token:
        raise InvalidTokenError("missing token")
    try:
        payload = jwt.decode(
            token,
            settings.jwt_secret,
            algorithms=[settings.jwt_algorithm],
            # ``require`` ensures tokens without the claims we depend on are
            # rejected rather than silently yielding partial principals.
            options={"require": ["sub", "exp", "iat"]},
        )
    except JWTError as exc:  # bad signature, expired, malformed, wrong alg, ...
        raise InvalidTokenError(str(exc) or "invalid token") from exc

    subject = payload.get("sub")
    role = payload.get("role")
    if not isinstance(subject, str) or not subject:
        raise InvalidTokenError("token missing subject")
    if not isinstance(role, str) or not role:
        raise InvalidTokenError("token missing role")

    return TokenClaims(
        subject=subject,
        role=role,
        issued_at=datetime.fromtimestamp(int(payload["iat"]), tz=timezone.utc),
        expires_at=datetime.fromtimestamp(int(payload["exp"]), tz=timezone.utc),
    )
