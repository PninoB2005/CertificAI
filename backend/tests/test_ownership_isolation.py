"""Property and unit tests for resource ownership isolation (Property 6).

Property 6 — Resource ownership isolation (Validates: Requirements 3.4): for
every resource set with mixed owners and every non-admin user, the queryable
result contains only resources owned by that user. An administrator, by
contrast, sees the full set unchanged.

These tests exercise the pure RBAC helper :func:`app.core.deps.scope_to_owner`
directly — no database or FastAPI involved — so the ownership guarantee is
validated at its source. ``scope_to_owner`` is the function every
ownership-scoped listing endpoint delegates to, so pinning its behaviour here
pins the behaviour of those endpoints.
"""

from __future__ import annotations

from dataclasses import dataclass

from hypothesis import given, settings
from hypothesis import strategies as st

from app.core.deps import (
    ROLE_ADMIN,
    ROLE_USER,
    is_admin,
    scope_to_owner,
)

# >=100 examples per the testing strategy. The helper is pure and cheap, so a
# generous count comes effectively for free; the deadline is disabled to avoid
# flaky failures under a loaded CI scheduler.
_PBT = settings(max_examples=200, deadline=None)


@dataclass(frozen=True)
class _Resource:
    """A minimal stand-in for an owned resource (certificate, signature, ...).

    Only the owning user id matters for ownership scoping; ``tag`` gives each
    instance a distinct identity so we can assert the filter preserves the
    *actual* resources and order rather than merely the right count.
    """

    owner_id: int
    tag: int


def _owner_of(r: _Resource) -> int:
    return r.owner_id


# Owner ids are drawn from a deliberately small pool so that generated
# collections reliably contain several resources sharing an owner and, with high
# probability, resources the requester does and does not own ("mixed owners").
_owner_ids = st.integers(min_value=1, max_value=8)
_requester_ids = st.integers(min_value=1, max_value=8)

# A resource set with mixed owners: each element pairs an owner id with a unique
# tag (its index) so equality distinguishes otherwise-identical owners.
_resource_sets = st.lists(_owner_ids, min_size=0, max_size=30).map(
    lambda owners: [_Resource(owner_id=o, tag=i) for i, o in enumerate(owners)]
)

# Non-admin roles: the canonical "user" role plus arbitrary non-admin strings
# and ``None`` to confirm anything that is not exactly "admin" is treated as a
# least-privilege non-admin.
_non_admin_roles = st.one_of(
    st.just(ROLE_USER),
    st.none(),
    st.text(min_size=0, max_size=12).filter(lambda s: s != ROLE_ADMIN),
)


# --- Property 6, direction 1: non-admins see only their own resources --------


@_PBT
@given(
    resources=_resource_sets,
    role=_non_admin_roles,
    requester_id=_requester_ids,
)
def test_non_admin_sees_only_own_resources(
    resources: list[_Resource], role: str | None, requester_id: int
) -> None:
    """A non-admin's scoped result contains exactly their owned resources.

    Every returned resource is owned by the requester (no leakage), and every
    resource in the input owned by the requester is returned (no over-filtering)
    — i.e. the result equals the owned subset, in input order.

    Validates: Requirements 3.4
    """
    assert not is_admin(role)  # guard: the generator only yields non-admins

    result = scope_to_owner(
        resources, role=role, requester_id=requester_id, owner_of=_owner_of
    )

    # No leakage: nothing owned by another user escapes the filter.
    assert all(r.owner_id == requester_id for r in result)

    # No over-filtering, and order preserved: the result is precisely the
    # owned sublist of the input.
    expected = [r for r in resources if r.owner_id == requester_id]
    assert result == expected

    # The result is a subset of the input (no fabricated resources).
    assert set(result).issubset(set(resources))


# --- Property 6, direction 2: admins see the full set ------------------------


@_PBT
@given(resources=_resource_sets, requester_id=_requester_ids)
def test_admin_sees_all_resources(
    resources: list[_Resource], requester_id: int
) -> None:
    """An admin's scoped result is the full input set, unchanged and in order.

    Validates: Requirements 3.4
    """
    result = scope_to_owner(
        resources,
        role=ROLE_ADMIN,
        requester_id=requester_id,
        owner_of=_owner_of,
    )
    assert result == resources


# --- Property 6, cross-check: the two roles partition then union -------------


@_PBT
@given(resources=_resource_sets, requester_id=_requester_ids)
def test_non_admin_result_is_subset_of_admin_result(
    resources: list[_Resource], requester_id: int
) -> None:
    """What a non-admin sees is always a subset of what an admin sees.

    This ties ownership isolation to authorization monotonicity: scoping can
    only ever remove resources for a non-admin, never add any the admin view
    lacks.

    Validates: Requirements 3.4
    """
    admin_view = scope_to_owner(
        resources,
        role=ROLE_ADMIN,
        requester_id=requester_id,
        owner_of=_owner_of,
    )
    user_view = scope_to_owner(
        resources,
        role=ROLE_USER,
        requester_id=requester_id,
        owner_of=_owner_of,
    )
    assert set(user_view).issubset(set(admin_view))
    # And every item a non-admin is denied is owned by someone else.
    denied = set(admin_view) - set(user_view)
    assert all(r.owner_id != requester_id for r in denied)


# --- Unit tests: concrete examples -------------------------------------------


def test_mixed_owners_filtered_for_non_admin() -> None:
    """A concrete mixed-owner set is filtered to the requester's own (R3.4)."""
    resources = [
        _Resource(owner_id=1, tag=0),
        _Resource(owner_id=2, tag=1),
        _Resource(owner_id=1, tag=2),
        _Resource(owner_id=3, tag=3),
    ]
    result = scope_to_owner(
        resources, role=ROLE_USER, requester_id=1, owner_of=_owner_of
    )
    assert result == [
        _Resource(owner_id=1, tag=0),
        _Resource(owner_id=1, tag=2),
    ]


def test_admin_sees_every_owner() -> None:
    """An admin sees resources belonging to every owner (R3.4)."""
    resources = [
        _Resource(owner_id=1, tag=0),
        _Resource(owner_id=2, tag=1),
        _Resource(owner_id=3, tag=2),
    ]
    result = scope_to_owner(
        resources, role=ROLE_ADMIN, requester_id=99, owner_of=_owner_of
    )
    assert result == resources


def test_non_admin_with_no_owned_resources_gets_empty() -> None:
    """A non-admin owning none of the resources receives an empty list (R3.4)."""
    resources = [_Resource(owner_id=2, tag=0), _Resource(owner_id=3, tag=1)]
    result = scope_to_owner(
        resources, role=ROLE_USER, requester_id=1, owner_of=_owner_of
    )
    assert result == []


def test_empty_resource_set_is_empty_for_both_roles() -> None:
    """An empty input yields an empty result regardless of role (R3.4)."""
    assert (
        scope_to_owner([], role=ROLE_USER, requester_id=1, owner_of=_owner_of)
        == []
    )
    assert (
        scope_to_owner([], role=ROLE_ADMIN, requester_id=1, owner_of=_owner_of)
        == []
    )
