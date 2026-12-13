"""Integration/edge tests for auth and profile endpoints (task 7.1).

Exercises the routes wired in :func:`app.main.create_app` end to end against an
in-memory SQLite database and a deterministic JWT secret, covering every case
the task lists:

* registration success + ``user_registered`` audit (R1.1, R1.5) and that the
  response never leaks the password hash (R18.3);
* duplicate email reported as in-use (R1.3);
* weak password reported as a policy violation (R1.4);
* valid login issues a JWT + ``login`` audit (R2.1);
* invalid login rejected with no JWT (R2.2) and non-enumerating between unknown
  email and wrong password;
* logout records a ``logout`` audit entry (R2.4);
* password recovery is non-enumerating (R2.5);
* profile read shows name/email/role/identity (R4.1) and update persists +
  audits ``profile_updated`` (R4.2).

The database dependency is overridden with a shared in-memory SQLite session
(``StaticPool`` so every session sees the same rows) and ``get_settings`` is
overridden with a fixed-secret :class:`Settings` so login tokens are signed
without the ambient environment.
"""

from __future__ import annotations

import sqlite3

import pytest
from fastapi.testclient import TestClient
from sqlalchemy import create_engine, event
from sqlalchemy.orm import Session, sessionmaker
from sqlalchemy.pool import StaticPool

from app.core import config
from app.core.config import Settings, get_settings
from app.core.database import get_db
from app.main import create_app
from app.models import Base, Role, User
from app.services.auth_service import verify_token

# A strong password satisfying the policy (>=12 chars, upper/lower/digit/symbol).
_GOOD_PASSWORD = "Str0ng-Passw0rd!"
# A weak password: too short and missing character classes.
_WEAK_PASSWORD = "short"

_TEST_JWT_SECRET = "auth-profile-test-secret"
_TEST_CA_PASSPHRASE = "auth-profile-test-ca-passphrase"

# Deterministic settings so issued JWTs are verifiable without the environment.
_TEST_SETTINGS = Settings(
    _env_file=None,
    JWT_SECRET=_TEST_JWT_SECRET,
    CA_KEY_PASSPHRASE=_TEST_CA_PASSPHRASE,
)


@pytest.fixture(autouse=True)
def _pin_settings(monkeypatch: pytest.MonkeyPatch):
    """Make every ``get_settings()`` call return the deterministic test settings.

    ``login`` receives settings via a FastAPI dependency (overridden below), but
    ``get_current_user`` -> ``verify_token`` calls the module-level
    ``get_settings()`` directly. Pinning that function here ensures the token
    issued at login and the token verified on a protected route share one secret,
    and that ``Settings`` never tries to read unset env vars for the required
    secret fields.
    """
    monkeypatch.setattr(config, "get_settings", lambda: _TEST_SETTINGS)
    # ``auth_service`` imported ``get_settings`` by reference; repoint it too.
    import app.services.auth_service as auth_mod

    monkeypatch.setattr(auth_mod, "get_settings", lambda: _TEST_SETTINGS)
    yield


def _make_sessionmaker() -> sessionmaker[Session]:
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
    sm = sessionmaker(bind=engine, autoflush=False, expire_on_commit=False)
    # Seed the canonical roles the migration would create (R3.1).
    with sm() as db:
        for name in ("user", "admin"):
            if db.query(Role).filter(Role.name == name).one_or_none() is None:
                db.add(Role(name=name))
        db.commit()
    return sm


@pytest.fixture()
def session_factory() -> sessionmaker[Session]:
    return _make_sessionmaker()


@pytest.fixture()
def client(session_factory: sessionmaker[Session]) -> TestClient:
    app = create_app()

    def _override_get_db():
        db = session_factory()
        try:
            yield db
        finally:
            db.close()

    app.dependency_overrides[get_db] = _override_get_db
    app.dependency_overrides[get_settings] = lambda: _TEST_SETTINGS
    return TestClient(app)


def _audit_events(session_factory: sessionmaker[Session]) -> list[str]:
    """Return the recorded audit event types, oldest first."""
    from app.models import AuditLog

    with session_factory() as db:
        rows = db.query(AuditLog).order_by(AuditLog.id.asc()).all()
        return [r.event_type for r in rows]


def _register(client: TestClient, *, email: str, name: str, password: str):
    return client.post(
        "/api/auth/register",
        json={"email": email, "name": name, "password": password},
    )


# --- Registration ------------------------------------------------------------


def test_register_success_creates_user_with_identity_and_audit(
    client: TestClient, session_factory: sessionmaker[Session]
) -> None:
    """Registration creates a user with the ``user`` role + digital identity,
    writes a ``user_registered`` audit entry, and never returns the hash
    (R1.1, R1.5, R18.3)."""
    resp = _register(
        client, email="Alice@Example.test", name="Alice", password=_GOOD_PASSWORD
    )
    assert resp.status_code == 201
    body = resp.json()

    user = body["user"]
    # Email is normalized to lowercase; role is the default ``user`` (R1.1, R3.1).
    assert user["email"] == "alice@example.test"
    assert user["name"] == "Alice"
    assert user["role"] == "user"
    # Digital identity seeded from the name (R4.3 inputs).
    assert user["identity"]["common_name"] == "Alice"

    # No secret material in the response (R18.3).
    assert "password_hash" not in user
    assert "password" not in str(body).lower() or "password_hash" not in str(body)

    # The user row stores only a hash, never the plaintext (R1.2).
    with session_factory() as db:
        row = db.query(User).filter(User.email == "alice@example.test").one()
        assert row.password_hash != _GOOD_PASSWORD
        assert row.password_hash.startswith("$argon2")

    # Exactly one ``user_registered`` audit entry (R1.5).
    assert _audit_events(session_factory) == ["user_registered"]


def test_register_duplicate_email_is_rejected(client: TestClient) -> None:
    """A second registration with the same email is reported as in-use (R1.3)."""
    first = _register(
        client, email="bob@example.test", name="Bob", password=_GOOD_PASSWORD
    )
    assert first.status_code == 201

    dup = _register(
        client, email="bob@example.test", name="Bob Two", password=_GOOD_PASSWORD
    )
    assert dup.status_code == 409
    assert "use" in dup.json()["detail"].lower()


def test_register_duplicate_email_is_case_insensitive(client: TestClient) -> None:
    """Email uniqueness ignores case (``Bob`` == ``bob``) (R1.3)."""
    assert (
        _register(
            client, email="carol@example.test", name="Carol", password=_GOOD_PASSWORD
        ).status_code
        == 201
    )
    dup = _register(
        client, email="CAROL@EXAMPLE.TEST", name="Carol", password=_GOOD_PASSWORD
    )
    assert dup.status_code == 409


def test_register_weak_password_reports_policy_violation(
    client: TestClient, session_factory: sessionmaker[Session]
) -> None:
    """A weak password is rejected with the policy violations (R1.4), and no
    user or audit entry is created."""
    resp = _register(
        client, email="dave@example.test", name="Dave", password=_WEAK_PASSWORD
    )
    assert resp.status_code == 422
    detail = resp.json()["detail"]
    assert detail["violations"], "expected at least one policy violation"

    with session_factory() as db:
        assert db.query(User).count() == 0
    assert _audit_events(session_factory) == []


# --- Login -------------------------------------------------------------------


def test_login_valid_credentials_issues_jwt_and_audit(
    client: TestClient, session_factory: sessionmaker[Session]
) -> None:
    """Valid credentials return a verifiable JWT and write a ``login`` audit
    entry (R2.1)."""
    _register(
        client, email="erin@example.test", name="Erin", password=_GOOD_PASSWORD
    )

    resp = client.post(
        "/api/auth/login",
        json={"email": "erin@example.test", "password": _GOOD_PASSWORD},
    )
    assert resp.status_code == 200
    body = resp.json()
    assert body["token_type"] == "bearer"
    token = body["access_token"]
    assert token

    # The token verifies and carries the right principal/role.
    claims = verify_token(token, settings=_TEST_SETTINGS)
    assert claims.role == "user"
    assert body["user"]["email"] == "erin@example.test"

    assert _audit_events(session_factory) == ["user_registered", "login"]


def test_login_wrong_password_rejected_no_jwt(
    client: TestClient, session_factory: sessionmaker[Session]
) -> None:
    """A wrong password is rejected with 401 and no token (R2.2)."""
    _register(
        client, email="frank@example.test", name="Frank", password=_GOOD_PASSWORD
    )
    resp = client.post(
        "/api/auth/login",
        json={"email": "frank@example.test", "password": "Wr0ng-Passw0rd!"},
    )
    assert resp.status_code == 401
    assert "access_token" not in resp.json()
    # A failed login is still audited (R16.1).
    assert _audit_events(session_factory) == ["user_registered", "login"]


def test_login_unknown_email_non_enumerating(client: TestClient) -> None:
    """An unknown email yields the same 401/message as a wrong password (R2.2)."""
    _register(
        client, email="grace@example.test", name="Grace", password=_GOOD_PASSWORD
    )
    wrong_pw = client.post(
        "/api/auth/login",
        json={"email": "grace@example.test", "password": "Wr0ng-Passw0rd!"},
    )
    unknown = client.post(
        "/api/auth/login",
        json={"email": "nobody@example.test", "password": _GOOD_PASSWORD},
    )
    assert wrong_pw.status_code == unknown.status_code == 401
    # Identical response body: the two failure modes are indistinguishable.
    assert wrong_pw.json() == unknown.json()


# --- Logout ------------------------------------------------------------------


def _bearer(client: TestClient, email: str, password: str) -> dict[str, str]:
    resp = client.post(
        "/api/auth/login", json={"email": email, "password": password}
    )
    assert resp.status_code == 200
    return {"Authorization": f"Bearer {resp.json()['access_token']}"}


def test_logout_records_audit(
    client: TestClient, session_factory: sessionmaker[Session]
) -> None:
    """Logout records a ``logout`` audit entry for the session (R2.4)."""
    _register(
        client, email="heidi@example.test", name="Heidi", password=_GOOD_PASSWORD
    )
    headers = _bearer(client, "heidi@example.test", _GOOD_PASSWORD)

    resp = client.post("/api/auth/logout", headers=headers)
    assert resp.status_code == 200
    assert _audit_events(session_factory) == [
        "user_registered",
        "login",
        "logout",
    ]


def test_logout_requires_authentication(client: TestClient) -> None:
    """Logout without a token is rejected with 401 (R2.3)."""
    assert client.post("/api/auth/logout").status_code == 401


# --- Recovery ----------------------------------------------------------------


def test_recovery_is_non_enumerating(client: TestClient) -> None:
    """Recovery returns the same response for registered and unknown emails (R2.5)."""
    _register(
        client, email="ivan@example.test", name="Ivan", password=_GOOD_PASSWORD
    )
    known = client.post(
        "/api/auth/recover", json={"email": "ivan@example.test"}
    )
    unknown = client.post(
        "/api/auth/recover", json={"email": "ghost@example.test"}
    )
    assert known.status_code == unknown.status_code == 200
    assert known.json() == unknown.json()


# --- Profile read/update -----------------------------------------------------


def test_get_me_returns_profile_and_identity(client: TestClient) -> None:
    """``GET /me`` shows name, email, role, and identity, never the hash
    (R4.1, R18.3)."""
    _register(
        client, email="judy@example.test", name="Judy", password=_GOOD_PASSWORD
    )
    headers = _bearer(client, "judy@example.test", _GOOD_PASSWORD)

    resp = client.get("/api/me", headers=headers)
    assert resp.status_code == 200
    body = resp.json()
    assert body["email"] == "judy@example.test"
    assert body["name"] == "Judy"
    assert body["role"] == "user"
    assert body["identity"]["common_name"] == "Judy"
    assert "password_hash" not in body


def test_get_me_requires_authentication(client: TestClient) -> None:
    """``GET /me`` without a token is rejected with 401 (R2.3)."""
    assert client.get("/api/me").status_code == 401


def test_patch_me_persists_changes_and_audits(
    client: TestClient, session_factory: sessionmaker[Session]
) -> None:
    """``PATCH /me`` updates editable fields, persists them, and writes a
    ``profile_updated`` audit entry (R4.2)."""
    _register(
        client, email="mallory@example.test", name="Mallory", password=_GOOD_PASSWORD
    )
    headers = _bearer(client, "mallory@example.test", _GOOD_PASSWORD)

    resp = client.patch(
        "/api/me",
        headers=headers,
        json={
            "name": "Mallory Updated",
            "identity_organization": "ACME",
            "identity_country": "CO",
        },
    )
    assert resp.status_code == 200
    body = resp.json()
    assert body["name"] == "Mallory Updated"
    assert body["identity"]["organization"] == "ACME"
    assert body["identity"]["country"] == "CO"

    # Change is persisted (a fresh GET reflects it).
    again = client.get("/api/me", headers=headers)
    assert again.json()["name"] == "Mallory Updated"

    # The update is audited (R4.2).
    assert _audit_events(session_factory) == [
        "user_registered",
        "login",
        "profile_updated",
    ]


def test_patch_me_rejects_unknown_fields(client: TestClient) -> None:
    """A patch with an unknown field is rejected at the schema boundary (R18.1)."""
    _register(
        client, email="niaj@example.test", name="Niaj", password=_GOOD_PASSWORD
    )
    headers = _bearer(client, "niaj@example.test", _GOOD_PASSWORD)
    resp = client.patch(
        "/api/me", headers=headers, json={"email": "new@example.test"}
    )
    assert resp.status_code == 422


def test_patch_me_requires_authentication(client: TestClient) -> None:
    """``PATCH /me`` without a token is rejected with 401 (R2.3)."""
    assert client.patch("/api/me", json={"name": "X"}).status_code == 401


# --- Phase 1 checkpoint: register -> login -> profile end to end -------------


def test_register_login_profile_end_to_end(
    client: TestClient, session_factory: sessionmaker[Session]
) -> None:
    """Phase 1 integration gate: a single account walks the whole flow.

    Registers a new user, logs in with the returned credentials, uses the
    issued JWT to read ``GET /api/me``, and confirms the profile matches the
    registration data. This is the TestClient-level stand-in for the live
    PostgreSQL walkthrough and exercises every endpoint the checkpoint names
    (R1.1 register, R2.1 login + JWT, R4.1 profile) against one shared database.
    """
    # 1) Register.
    reg = _register(
        client, email="phase1@example.test", name="Phase One", password=_GOOD_PASSWORD
    )
    assert reg.status_code == 201
    reg_user = reg.json()["user"]
    assert reg_user["email"] == "phase1@example.test"
    assert reg_user["role"] == "user"
    assert "password_hash" not in reg_user

    # 2) Login with those exact credentials yields a verifiable bearer token.
    login = client.post(
        "/api/auth/login",
        json={"email": "phase1@example.test", "password": _GOOD_PASSWORD},
    )
    assert login.status_code == 200
    token = login.json()["access_token"]
    assert token
    claims = verify_token(token, settings=_TEST_SETTINGS)
    assert claims.role == "user"

    # 3) The token authorizes the profile endpoint and the profile is consistent.
    me = client.get("/api/me", headers={"Authorization": f"Bearer {token}"})
    assert me.status_code == 200
    profile = me.json()
    assert profile["email"] == "phase1@example.test"
    assert profile["name"] == "Phase One"
    assert profile["role"] == "user"
    assert profile["identity"]["common_name"] == "Phase One"
    assert "password_hash" not in profile

    # The flow left exactly the register + login audit trail, in order.
    assert _audit_events(session_factory) == ["user_registered", "login"]
