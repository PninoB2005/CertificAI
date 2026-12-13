"""Property and unit tests for the single-role invariant (Property 4).

Property 4 — Single role invariant (Validates: Requirements 3.1): for every user
created through the registration path, exactly one role is assigned (and by
default that role is ``user``).

Requirement 3.1 states the system SHALL assign every user exactly one role,
either ``user`` or ``admin``. The registration endpoint/service (task 7) does
not exist yet, so this test pins the invariant at the model/persistence layer —
the layer the eventual registration path must respect:

* a ``User`` row carries a single ``role_id`` foreign key, and that key resolves
  to exactly one ``Role`` (the FK cardinality enforces "exactly one");
* ``role_id`` is NOT NULL, so a user can never be persisted with *zero* roles;
* the default registration assignment yields the single ``user`` role.

The tests run against an in-memory SQLite database built from the shared
``Base.metadata`` so the real column/constraint definitions are exercised
without a live PostgreSQL server. SQLite foreign keys are enabled explicitly so
the NOT NULL / FK contracts behave as in production.
"""

from __future__ import annotations

import sqlite3

import pytest
from hypothesis import HealthCheck, given, settings
from hypothesis import strategies as st
from sqlalchemy import create_engine, event, select
from sqlalchemy.exc import IntegrityError
from sqlalchemy.orm import Session, sessionmaker

from app.core.deps import ROLE_ADMIN, ROLE_USER
from app.models import Base, Role, User

# >=100 examples per the testing strategy. Each example opens a fresh in-memory
# database, which is cheap but not instant, so the deadline is relaxed to avoid
# flaky per-example deadline failures, and the function-scoped-fixture health
# check is suppressed because we deliberately share one engine per test.
_PBT = settings(
    max_examples=150,
    deadline=None,
    suppress_health_check=[HealthCheck.function_scoped_fixture],
)

# The two valid role names (R3.1). "user" is the default assigned to a freshly
# registered account; "admin" exists but is never assigned by self-registration.
_ROLE_NAMES = (ROLE_USER, ROLE_ADMIN)


def _make_sessionmaker() -> sessionmaker[Session]:
    """Build a sessionmaker over a fresh in-memory SQLite schema.

    A single shared-cache in-memory connection is used for the lifetime of the
    returned factory so every session sees the same tables/rows. Foreign-key
    enforcement is turned on (off by default in SQLite) so the ``role_id`` FK
    and NOT NULL contracts are actually checked.
    """
    engine = create_engine(
        "sqlite://",
        connect_args={"check_same_thread": False},
    )

    @event.listens_for(engine, "connect")
    def _enable_sqlite_fks(dbapi_connection, _record):  # noqa: ANN001
        if isinstance(dbapi_connection, sqlite3.Connection):
            cursor = dbapi_connection.cursor()
            cursor.execute("PRAGMA foreign_keys=ON")
            cursor.close()

    Base.metadata.create_all(engine)
    return sessionmaker(bind=engine, autoflush=False, expire_on_commit=False)


def _seed_roles(db: Session) -> dict[str, int]:
    """Insert the two canonical roles and return a name -> id map."""
    ids: dict[str, int] = {}
    for name in _ROLE_NAMES:
        role = Role(name=name)
        db.add(role)
        db.flush()
        ids[name] = role.id
    db.commit()
    return ids


def _register_user(
    db: Session,
    *,
    email: str,
    name: str,
    role_id: int,
) -> User:
    """Model the persistence step of the registration path.

    This mirrors what the registration service (task 7) must do: create a user
    bound to exactly one role id. Password hashing/validation live elsewhere; a
    placeholder hash keeps this test focused on the role invariant.
    """
    user = User(
        email=email,
        name=name,
        password_hash="argon2-placeholder-hash",
        role_id=role_id,
    )
    db.add(user)
    db.commit()
    db.refresh(user)
    return user


# --- Generators --------------------------------------------------------------

# Emails are kept unique per example by suffixing with a generated integer; the
# local part is a small ascii token so the generated address is well-formed.
_local_parts = st.text(
    alphabet="abcdefghijklmnopqrstuvwxyz0123456789", min_size=1, max_size=12
)
_names = st.text(min_size=1, max_size=40)
_unique_suffix = st.integers(min_value=0, max_value=2**31 - 1)


# --- Property 4: single role invariant ---------------------------------------


@_PBT
@given(local=_local_parts, display_name=_names, suffix=_unique_suffix)
def test_default_registration_assigns_exactly_the_user_role(
    local: str, display_name: str, suffix: int
) -> None:
    """A user created via the default registration path has exactly one role,
    and that role is ``user``.

    "Exactly one" is asserted three ways: the user resolves to a single non-null
    ``Role`` object, its id matches exactly one row in ``roles``, and the role
    name is the default ``user``.

    Validates: Requirements 3.1
    """
    SessionFactory = _make_sessionmaker()
    with SessionFactory() as db:
        role_ids = _seed_roles(db)
        user = _register_user(
            db,
            email=f"{local}+{suffix}@example.test",
            name=display_name,
            role_id=role_ids[ROLE_USER],
        )

        # Exactly one role object, non-null.
        assert user.role is not None
        assert isinstance(user.role, Role)
        assert user.role.name == ROLE_USER

        # The FK points at exactly one roles row.
        matching = db.execute(
            select(Role).where(Role.id == user.role_id)
        ).scalars().all()
        assert len(matching) == 1
        assert matching[0].name == ROLE_USER


@_PBT
@given(
    local=_local_parts,
    display_name=_names,
    suffix=_unique_suffix,
    role_name=st.sampled_from(_ROLE_NAMES),
)
def test_any_persisted_user_has_exactly_one_role(
    local: str, display_name: str, suffix: int, role_name: str
) -> None:
    """Regardless of which valid role is assigned, a persisted user resolves to
    exactly one role.

    This generalises the invariant beyond the default: whatever single role the
    registration path assigns, the user never carries zero or many roles.

    Validates: Requirements 3.1
    """
    SessionFactory = _make_sessionmaker()
    with SessionFactory() as db:
        role_ids = _seed_roles(db)
        user = _register_user(
            db,
            email=f"{local}+{suffix}@example.test",
            name=display_name,
            role_id=role_ids[role_name],
        )

        assert user.role is not None
        assert user.role.name == role_name
        # The assigned role name is one of exactly the two valid names (R3.1).
        assert user.role.name in _ROLE_NAMES

        distinct_role_ids = {
            r.id
            for r in db.execute(
                select(Role).where(Role.id == user.role_id)
            ).scalars()
        }
        assert distinct_role_ids == {user.role_id}


# --- Negative invariant: zero roles is impossible ----------------------------


def test_user_without_role_is_rejected() -> None:
    """Persisting a user with no role (NULL ``role_id``) violates the schema.

    The NOT NULL ``role_id`` column is the structural guarantee that "exactly
    one role" can never degrade to "zero roles" (R3.1).
    """
    SessionFactory = _make_sessionmaker()
    with SessionFactory() as db:
        _seed_roles(db)
        orphan = User(
            email="no-role@example.test",
            name="No Role",
            password_hash="argon2-placeholder-hash",
            role_id=None,  # type: ignore[arg-type]
        )
        db.add(orphan)
        with pytest.raises(IntegrityError):
            db.commit()


def test_user_role_id_must_reference_existing_role() -> None:
    """A ``role_id`` that matches no role row is rejected by the FK (R3.1).

    This closes the other direction of "exactly one": the single assigned role
    must actually exist, so a user cannot point at a phantom role.
    """
    SessionFactory = _make_sessionmaker()
    with SessionFactory() as db:
        _seed_roles(db)
        bad = User(
            email="phantom-role@example.test",
            name="Phantom",
            password_hash="argon2-placeholder-hash",
            role_id=999_999,  # no such role
        )
        db.add(bad)
        with pytest.raises(IntegrityError):
            db.commit()


# --- Unit test: concrete default-registration example ------------------------


def test_default_registration_example() -> None:
    """A concrete default registration yields a single ``user`` role (R3.1)."""
    SessionFactory = _make_sessionmaker()
    with SessionFactory() as db:
        role_ids = _seed_roles(db)
        user = _register_user(
            db,
            email="alice@example.test",
            name="Alice",
            role_id=role_ids[ROLE_USER],
        )
        assert user.role.name == ROLE_USER
        # Exactly one role row carries this user's role id.
        count = len(
            db.execute(
                select(Role).where(Role.id == user.role_id)
            ).scalars().all()
        )
        assert count == 1
