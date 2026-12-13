"""Property and unit tests for authorization monotonicity (Property 5).

Property 5 — Authorization monotonicity (Validates: Requirements 3.2, 16.4):
for every endpoint marked admin-only and every user, the access decision is
*deny* when the user's role is ``user`` and *allow* when the role is ``admin``.
Equivalently, the admin-only access decision is a monotone (step) function of
privilege: it is ``True`` exactly on the admin role and ``False`` on every
non-admin role, so granting the admin role never *removes* access and holding a
non-privileged role never *grants* it.

The admin-only decision has two interchangeable faces in the codebase, and both
are exercised here against the same generated role assignments:

* :func:`app.core.deps.is_admin` — the pure predicate the decision reduces to.
* :func:`app.core.deps.require_admin` — the FastAPI dependency that *admits*
  (returns the user) on allow and raises ``HTTPException(403)`` on deny. It is a
  plain function of ``current_user`` so it can be driven directly, without a
  running server, by handing it a user whose ``role.name`` is the generated
  role (R3.2). This is the same gate used by admin-only endpoints such as the
  audit query (R16.4).

No database or FastAPI app is involved: ``require_admin`` reads only
``current_user.role.name``, so a minimal stand-in object with that attribute
drives the real decision logic.
"""

from __future__ import annotations

from dataclasses import dataclass

import pytest
from fastapi import HTTPException
from hypothesis import given
from hypothesis import strategies as st
from hypothesis import settings as hyp_settings

from app.core.deps import ROLE_ADMIN, ROLE_USER, is_admin, require_admin

# >=100 examples per the testing strategy. The decision is a cheap pure
# function, but a disabled deadline keeps the suite immune to scheduling jitter.
_PBT = hyp_settings(max_examples=200, deadline=None)


# --- Minimal stand-ins for the authenticated principal -----------------------


@dataclass
class _FakeRole:
    """A role record exposing just the ``name`` field ``require_admin`` reads."""

    name: str | None


@dataclass
class _FakeUser:
    """A ``current_user`` stand-in carrying a single role (R3.1).

    ``require_admin`` only ever reads ``current_user.role`` and, when present,
    ``current_user.role.name``; nothing else on the real ``User`` row matters to
    the decision, so this is a faithful driver for the gate.
    """

    role: _FakeRole | None


def _user_with_role(role: str | None) -> _FakeUser:
    return _FakeUser(role=_FakeRole(name=role))


def _decision_via_require_admin(user: _FakeUser) -> bool:
    """Reduce the ``require_admin`` dependency to a boolean allow/deny.

    ``require_admin`` *admits* by returning the user and *denies* by raising a
    403 ``HTTPException``. We translate that into ``True`` (allow) / ``False``
    (deny) so it can be compared directly against the pure predicate.
    """
    try:
        require_admin(current_user=user)  # type: ignore[arg-type]
    except HTTPException as exc:
        assert exc.status_code == 403
        return False
    return True


# Role generators. The two valid role names are the heart of the property;
# arbitrary non-admin strings (and ``None``) are mixed in to show the gate's
# default stance is least privilege — anything that is not exactly ``admin`` is
# denied.
_non_admin_roles = st.one_of(
    st.just(ROLE_USER),
    st.none(),
    st.text(min_size=0, max_size=20).filter(lambda s: s != ROLE_ADMIN),
)
_any_roles = st.one_of(st.just(ROLE_ADMIN), _non_admin_roles)


# --- Property 5: authorization monotonicity ----------------------------------


@_PBT
@given(role=_any_roles)
def test_require_admin_matches_is_admin_predicate(role: str | None) -> None:
    """The endpoint gate admits exactly the roles the predicate calls admin.

    This is the monotonicity property stated as an equivalence: for every role
    assignment, ``require_admin`` allows iff ``is_admin(role)``. Because
    ``is_admin`` is ``True`` only on ``admin``, the allow-set is exactly the
    admin role and the decision never flips the wrong way.

    Validates: Requirements 3.2, 16.4
    """
    allowed = _decision_via_require_admin(_user_with_role(role))
    assert allowed == is_admin(role)


@_PBT
@given(role=_non_admin_roles)
def test_non_admin_role_is_denied(role: str | None) -> None:
    """Every non-admin role is denied the admin-only decision (R3.2).

    Validates: Requirements 3.2, 16.4
    """
    user = _user_with_role(role)
    assert is_admin(role) is False
    assert _decision_via_require_admin(user) is False
    with pytest.raises(HTTPException) as excinfo:
        require_admin(current_user=user)  # type: ignore[arg-type]
    assert excinfo.value.status_code == 403


@_PBT
@given(data=st.data())
def test_admin_role_is_allowed(data: st.DataObject) -> None:
    """The admin role is allowed the admin-only decision (R3.2, R16.4).

    The generator is trivial (the role is fixed to ``admin``), but running it
    under hypothesis keeps the allow direction inside the same >=100-example
    property sweep as the deny direction.

    Validates: Requirements 3.2, 16.4
    """
    data.draw(st.integers())  # keep the example counter advancing
    user = _user_with_role(ROLE_ADMIN)
    assert is_admin(ROLE_ADMIN) is True
    assert _decision_via_require_admin(user) is True
    # On allow, the dependency returns the authenticated principal unchanged.
    assert require_admin(current_user=user) is user  # type: ignore[arg-type]


@_PBT
@given(role=_any_roles)
def test_granting_admin_never_removes_access(role: str | None) -> None:
    """Monotonicity in privilege: admin access dominates any other role.

    For any starting role, replacing it with ``admin`` can only move the
    decision from deny to allow (or keep allow), never the reverse — the
    decision is monotone non-decreasing in privilege.

    Validates: Requirements 3.2, 16.4
    """
    before = _decision_via_require_admin(_user_with_role(role))
    after = _decision_via_require_admin(_user_with_role(ROLE_ADMIN))
    # ``after`` is always allow; ``before <= after`` as booleans captures that
    # the upgrade never downgrades access.
    assert after is True
    assert before <= after


# --- Unit tests: concrete examples -------------------------------------------


def test_user_role_denied_example() -> None:
    """A plain ``user`` is denied the admin gate with 403 (R3.2)."""
    with pytest.raises(HTTPException) as excinfo:
        require_admin(current_user=_user_with_role(ROLE_USER))  # type: ignore[arg-type]
    assert excinfo.value.status_code == 403
    assert is_admin(ROLE_USER) is False


def test_admin_role_allowed_example() -> None:
    """A plain ``admin`` is admitted and returned unchanged (R3.2, R16.4)."""
    user = _user_with_role(ROLE_ADMIN)
    assert require_admin(current_user=user) is user  # type: ignore[arg-type]
    assert is_admin(ROLE_ADMIN) is True


def test_missing_role_denied_example() -> None:
    """A user with no role record at all is denied (least privilege)."""
    with pytest.raises(HTTPException) as excinfo:
        require_admin(current_user=_FakeUser(role=None))  # type: ignore[arg-type]
    assert excinfo.value.status_code == 403
