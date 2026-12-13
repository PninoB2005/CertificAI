"""Endpoint tests for the admin audit query ``GET /api/audit`` (R16.3, R16.4).

These exercise the router wired in ``app.main`` at ``/api/audit``:

* an administrator can query the audit trail and receives complete entries,
  newest first (R16.3);
* a non-admin is denied with a 403 authorization error (R16.4);
* an unauthenticated caller is denied with a 401.

The database and current-user resolution are overridden with an in-memory
SQLite session and a stand-in user so the route's RBAC gate and serialization
run end to end without a live PostgreSQL server or real JWT.
"""

from __future__ import annotations

import sqlite3
from datetime import datetime, timedelta, timezone

import pytest
from fastapi.testclient import TestClient
from sqlalchemy import create_engine, event
from sqlalchemy.orm import Session, sessionmaker
from sqlalchemy.pool import StaticPool

from app.core.database import get_db
from app.core.deps import ROLE_ADMIN, ROLE_USER, get_current_user, require_admin
from app.main import create_app
from app.models import Base, Role, User
from app.services import audit_service


def _make_sessionmaker() -> sessionmaker[Session]:
    # A single shared in-memory database: ``StaticPool`` keeps one underlying
    # connection so every session (fixture seeding, the dependency override, the
    # current-user override) sees the same tables and rows. Without it each
    # ``sqlite://`` connection would get its own empty database.
    engine = create_engine(
        "sqlite://",
        connect_args={"check_same_thread": False},
        poolclass=StaticPool,
    )

    @event.listens_for(engine, "connect")
    def _enable_sqlite_fks(dbapi_connection, _record):  # noqa: ANN001
        if isinstance(dbapi_connection, sqlite3.Connection):
            cursor = dbapi_connection.cursor()
            cursor.execute("PRAGMA foreign_keys=ON")
            cursor.close()

    Base.metadata.create_all(engine)
    return sessionmaker(bind=engine, autoflush=False, expire_on_commit=False)


def _seed_user(db: Session, *, email: str, role_name: str) -> User:
    role = db.query(Role).filter(Role.name == role_name).one_or_none()
    if role is None:
        role = Role(name=role_name)
        db.add(role)
        db.flush()
    user = User(
        email=email,
        name=role_name.title(),
        password_hash="argon2-placeholder-hash",
        role_id=role.id,
    )
    db.add(user)
    db.commit()
    db.refresh(user)
    return user


@pytest.fixture()
def session_factory() -> sessionmaker[Session]:
    return _make_sessionmaker()


def _client_with_db(session_factory: sessionmaker[Session]) -> TestClient:
    app = create_app()

    def _override_get_db():
        db = session_factory()
        try:
            yield db
        finally:
            db.close()

    app.dependency_overrides[get_db] = _override_get_db
    return TestClient(app)


def test_admin_can_query_audit_logs(session_factory: sessionmaker[Session]) -> None:
    """An admin receives the audit entries, newest first (R16.3)."""
    with session_factory() as db:
        admin = _seed_user(db, email="admin@example.test", role_name=ROLE_ADMIN)
        base = datetime(2024, 1, 1, tzinfo=timezone.utc)
        for i in range(3):
            audit_service.record_event(
                db,
                event_type=f"event_{i}",
                description=f"desc {i}",
                result=audit_service.RESULT_SUCCESS,
                user_id=admin.id,
                now=base + timedelta(minutes=i),
            )
        admin_id = admin.id

    client = _client_with_db(session_factory)

    # Generator override keeps the session open for the whole request so the
    # ``current_user.role`` relationship can lazy-load inside ``require_admin``.
    def _current_admin():
        db = session_factory()
        try:
            yield db.get(User, admin_id)
        finally:
            db.close()

    client.app.dependency_overrides[get_current_user] = _current_admin

    resp = client.get("/api/audit")
    assert resp.status_code == 200
    body = resp.json()
    assert [e["event_type"] for e in body] == ["event_2", "event_1", "event_0"]
    # Each entry is schema-complete (R16.2).
    for entry in body:
        assert entry["event_type"]
        assert entry["description"]
        assert entry["result"]
        assert entry["created_at"]


def test_non_admin_is_denied(session_factory: sessionmaker[Session]) -> None:
    """A non-admin user is denied the audit query with 403 (R16.4)."""
    with session_factory() as db:
        user = _seed_user(db, email="user@example.test", role_name=ROLE_USER)
        user_id = user.id

    client = _client_with_db(session_factory)

    def _current_user():
        db = session_factory()
        try:
            yield db.get(User, user_id)
        finally:
            db.close()

    client.app.dependency_overrides[get_current_user] = _current_user

    resp = client.get("/api/audit")
    assert resp.status_code == 403


def test_unauthenticated_is_denied(session_factory: sessionmaker[Session]) -> None:
    """A request without credentials is denied with 401."""
    client = _client_with_db(session_factory)
    resp = client.get("/api/audit")
    assert resp.status_code == 401
