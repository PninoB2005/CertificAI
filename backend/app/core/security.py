"""Password hashing and policy utilities.

This module centralises the two password primitives used across the
application:

* An Argon2id hash/verify wrapper (R1.2). User and admin account passwords are
  stored only as Argon2id hashes; the plaintext is never persisted.
* A *total* password-policy validator (R1.4, R6.5) applied to both account
  passwords and the key-protection password supplied when requesting a
  certificate.

Both helpers are deliberately dependency-light so they can be imported by the
auth service, the certificate-request flow, and the property tests without
pulling in the database or FastAPI.
"""

from __future__ import annotations

from dataclasses import dataclass, field

from passlib.context import CryptContext

# Argon2id is configured via passlib. passlib selects the argon2id variant by
# default for the ``argon2`` scheme (see the hash prefix ``$argon2id$``). The
# cost parameters use passlib's vetted defaults, which are appropriate for an
# academic deployment.
_pwd_context = CryptContext(schemes=["argon2"], deprecated="auto")


def hash_password(password: str) -> str:
    """Return an Argon2id hash of ``password``.

    The returned string is a self-describing PHC-format hash (it encodes the
    algorithm, parameters, and salt), suitable for storage in the
    ``users.password_hash`` column. The plaintext is never stored.
    """
    return _pwd_context.hash(password)


def verify_password(hashed: str, password: str) -> bool:
    """Return ``True`` iff ``password`` matches the stored Argon2id ``hashed``.

    This function is *total*: any malformed or non-Argon2 ``hashed`` value
    yields ``False`` rather than raising, so callers never have to guard the
    call. This keeps the verification path uniform for the round-trip property
    (verify of the correct password succeeds, of any other password fails).
    """
    try:
        return _pwd_context.verify(password, hashed)
    except (ValueError, TypeError):
        # Unknown/corrupt hash format or non-string input: treat as a failed
        # verification rather than propagating an exception.
        return False


# --- Password policy ---------------------------------------------------------

# Policy clauses (R1.4, R6.5). These apply identically to account passwords and
# to the key-protection password used for encrypted PKCS#8 private keys.
MIN_LENGTH = 12
MAX_LENGTH = 128
_SYMBOLS = set("!@#$%^&*()-_=+[]{};:,.<>/?|~`\"'\\")


@dataclass(frozen=True)
class PolicyResult:
    """The outcome of evaluating the password policy.

    ``ok`` is the single boolean predicate the property test asserts is total;
    ``violations`` lists the human-readable clauses that failed so the API can
    report *the policy violation* (R1.4/R6.5). ``ok`` is ``True`` exactly when
    ``violations`` is empty.
    """

    ok: bool
    violations: tuple[str, ...] = field(default_factory=tuple)


def password_violations(password: object) -> tuple[str, ...]:
    """Return the tuple of policy clauses ``password`` violates.

    Total over arbitrary input: a non-string value violates the type clause and
    short-circuits the remaining checks. An empty tuple means the password is
    acceptable.
    """
    if not isinstance(password, str):
        return ("must be a string",)

    violations: list[str] = []
    length = len(password)
    if length < MIN_LENGTH:
        violations.append(f"must be at least {MIN_LENGTH} characters")
    if length > MAX_LENGTH:
        violations.append(f"must be at most {MAX_LENGTH} characters")
    if not any(c.islower() for c in password):
        violations.append("must contain a lowercase letter")
    if not any(c.isupper() for c in password):
        violations.append("must contain an uppercase letter")
    if not any(c.isdigit() for c in password):
        violations.append("must contain a digit")
    if not any(c in _SYMBOLS for c in password):
        violations.append("must contain a symbol")
    return tuple(violations)


def check_password_policy(password: object) -> PolicyResult:
    """Evaluate the password policy and return a :class:`PolicyResult`.

    Total: returns a result for every input without raising.
    """
    violations = password_violations(password)
    return PolicyResult(ok=not violations, violations=violations)


def is_password_valid(password: object) -> bool:
    """Return ``True`` iff ``password`` satisfies every policy clause.

    Thin boolean wrapper over :func:`check_password_policy`, matching the
    "policy predicate is total" property.
    """
    return not password_violations(password)
