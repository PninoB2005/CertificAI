"""Property and unit tests for audit entry schema completeness (Property 29).

Property 29 — Audit entry schema completeness (Validates: Requirements 16.2):
for every audited event, the persisted audit entry has a non-empty event type,
timestamp, description, and result, and the related user reference where
applicable.

Requirement 16.2 states each Audit Log entry SHALL include the related user,
event type, timestamp, description, and operation result. The append-only writer
lives in :mod:`app.services.audit_service`; this module drives it over a wide
space of generated events and asserts the persisted row is always complete.

The tests run against a fresh in-memory SQLite database built from the shared
``Base.metadata`` so the real column/constraint definitions are exercised
without a live PostgreSQL server (mirroring the single-role invariant test).
Foreign keys are enabled so the nullable ``user_id`` FK behaves as in production:
a non-null ``user_id`` must reference a real user, and ``None`` is allowed for
anonymous/system events (the "where applicable" clause of R16.2).

**Validates: Requirements 16.2**
"""

from __future__ import annotations

import sqlite3

from hypothesis import HealthCheck, given, settings
from hypothesis import strategies as st
from sqlalchemy import create_engine, event, select
from sqlalchemy.orm import Session, sessionmaker

from app.core.deps import ROLE_USER
from app.models import AuditLog, Base, Role, User
from app.services import audit_service

# >=100 examples per the testing strategy. Each example opens a fresh in-memory
# database, so the deadline is relaxed to avoid flaky per-example deadline
# failures and the function-scoped-fixture health check is suppressed because we
# deliberately manage one engine per example.
_PBT = settings(
    max_examples=150,
    deadline=None,
    suppress_health_check=[HealthCheck.function_scoped_fixture],
)


def _make_sessionmaker() -> sessionmaker[Session]:
    """Build a sessionmaker over a fresh in-memory SQLite schema.

    Foreign-key enforcement is enabled (off by default in SQLite) so the
    ``audit_logs.user_id`` FK is actually checked, matching production.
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


def _seed_user(db: Session, *, suffix: int) -> int:
    """Insert one user (and its role) and return its id.

    Used so a generated ``user_id`` can reference a real row, exercising the
    "related user" half of R16.2.
    """
    role = Role(name=ROLE_USER)
    db.add(role)
    db.flush()
    user = User(
        email=f"audit-subject+{suffix}@example.test",
        name="Audit Subject",
        password_hash="argon2-placeholder-hash",
        role_id=role.id,
    )
    db.add(user)
    db.commit()
    db.refresh(user)
    return user.id


# --- Generators --------------------------------------------------------------

# Event types/descriptions/results are arbitrary non-empty strings (possibly
# padded with whitespace, to confirm the writer stores a meaningful,
# non-whitespace value). ``min_size=1`` plus a filter on the stripped value
# keeps them non-blank.
def _nonblank_text(max_size: int) -> st.SearchStrategy[str]:
    return st.text(min_size=1, max_size=max_size).filter(lambda s: s.strip() != "")


_event_types = _nonblank_text(64)
_descriptions = _nonblank_text(200)
_results = st.one_of(
    st.sampled_from([audit_service.RESULT_SUCCESS, audit_service.RESULT_FAILURE]),
    _nonblank_text(16),
)
# ``has_user`` toggles the "where applicable" clause: True -> a real user id,
# False -> None (anonymous/system event).
_has_user = st.booleans()
_unique_suffix = st.integers(min_value=0, max_value=2**31 - 1)


# --- Property 29: audit entry schema completeness ----------------------------


@_PBT
@given(
    event_type=_event_types,
    description=_descriptions,
    result=_results,
    has_user=_has_user,
    suffix=_unique_suffix,
)
def test_recorded_event_is_schema_complete(
    event_type: str,
    description: str,
    result: str,
    has_user: bool,
    suffix: int,
) -> None:
    """Every recorded event persists a complete audit entry.

    The persisted row always has a non-empty ``event_type``, ``description``,
    and ``result`` (whitespace stripped), a populated ``created_at`` timestamp,
    and a ``user_id`` that is either a real user (when applicable) or ``None``
    (anonymous/system events).

    **Validates: Requirements 16.2**
    """
    SessionFactory = _make_sessionmaker()
    with SessionFactory() as db:
        user_id = _seed_user(db, suffix=suffix) if has_user else None

        entry = audit_service.record_event(
            db,
            event_type=event_type,
            description=description,
            result=result,
            user_id=user_id,
        )

        # The returned object is complete.
        assert entry.id is not None
        assert isinstance(entry.event_type, str) and entry.event_type.strip() != ""
        assert isinstance(entry.description, str) and entry.description.strip() != ""
        assert isinstance(entry.result, str) and entry.result.strip() != ""
        assert entry.created_at is not None
        # Related user reference where applicable.
        assert entry.user_id == user_id

        # The leading/trailing whitespace is normalised away, so the stored
        # value is the meaningful content.
        assert entry.event_type == event_type.strip()
        assert entry.description == description.strip()
        assert entry.result == result.strip()

        # Re-read from the database to confirm persistence, not just the
        # in-memory object.
        persisted = db.execute(
            select(AuditLog).where(AuditLog.id == entry.id)
        ).scalar_one()
        assert persisted.event_type.strip() != ""
        assert persisted.description.strip() != ""
        assert persisted.result.strip() != ""
        assert persisted.created_at is not None
        assert persisted.user_id == user_id


# --- Negative invariant: blank required fields are rejected ------------------


@_PBT
@given(
    blank=st.sampled_from(["", " ", "\t", "\n", "   "]),
    field=st.sampled_from(["event_type", "description", "result"]),
)
def test_blank_required_field_is_rejected(blank: str, field: str) -> None:
    """A blank/whitespace-only required field raises instead of persisting.

    Completeness (R16.2) means an entry can never be stored with an empty
    ``event_type``, ``description``, or ``result``; the writer refuses rather
    than creating a blank row.

    **Validates: Requirements 16.2**
    """
    import pytest

    SessionFactory = _make_sessionmaker()
    with SessionFactory() as db:
        kwargs = {
            "event_type": "login",
            "description": "a description",
            "result": audit_service.RESULT_SUCCESS,
        }
        kwargs[field] = blank
        with pytest.raises(ValueError):
            audit_service.record_event(db, **kwargs)

        # Nothing was persisted.
        count = len(db.execute(select(AuditLog)).scalars().all())
        assert count == 0


# --- Unit tests: concrete examples -------------------------------------------


def test_record_event_with_user_example() -> None:
    """A concrete user-scoped event produces a complete entry (R16.2)."""
    SessionFactory = _make_sessionmaker()
    with SessionFactory() as db:
        uid = _seed_user(db, suffix=1)
        entry = audit_service.record_event(
            db,
            event_type=audit_service.EVENT_LOGIN,
            description="User logged in",
            result=audit_service.RESULT_SUCCESS,
            user_id=uid,
        )
        assert entry.user_id == uid
        assert entry.event_type == "login"
        assert entry.result == "success"
        assert entry.created_at is not None


def test_record_event_without_user_example() -> None:
    """A system/anonymous event stores ``user_id = None`` (R16.2)."""
    SessionFactory = _make_sessionmaker()
    with SessionFactory() as db:
        entry = audit_service.record_event(
            db,
            event_type="system_bootstrap",
            description="CA bootstrap performed",
            result=audit_service.RESULT_SUCCESS,
            user_id=None,
        )
        assert entry.user_id is None
        assert entry.created_at is not None


def test_list_events_returns_most_recent_first() -> None:
    """The admin query helper returns entries newest-first (R16.3)."""
    from datetime import datetime, timedelta, timezone

    SessionFactory = _make_sessionmaker()
    with SessionFactory() as db:
        base = datetime(2024, 1, 1, tzinfo=timezone.utc)
        for i in range(3):
            audit_service.record_event(
                db,
                event_type=f"event_{i}",
                description=f"desc {i}",
                result=audit_service.RESULT_SUCCESS,
                now=base + timedelta(minutes=i),
            )
        events = audit_service.list_events(db)
        assert [e.event_type for e in events] == ["event_2", "event_1", "event_0"]
