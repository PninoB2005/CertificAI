"""SQLAlchemy engine, session factory, and declarative base.

The database URL is sourced from the application ``Settings`` (task 2's
``app/core/config.py``) when available. If that module is not present yet, the
URL falls back to the ``DATABASE_URL`` environment variable with a sensible
local default so this module can be imported and tested in isolation.

No model persists private-key material (R6.3, R11.5); that invariant is owned by
the ORM models, but the engine/session layer is deliberately agnostic.
"""

from __future__ import annotations

import os
from collections.abc import Iterator

from sqlalchemy import create_engine
from sqlalchemy.orm import DeclarativeBase, Session, sessionmaker

_DEFAULT_DATABASE_URL = (
    "postgresql+psycopg2://certificai:change-me@localhost:5432/certificai"
)


def get_database_url() -> str:
    """Resolve the database URL.

    Prefers the application ``Settings`` object when ``app.core.config`` is
    available; otherwise reads ``DATABASE_URL`` from the environment, falling
    back to a local PostgreSQL default.
    """
    try:  # pragma: no cover - exercised once config.py (task 2) lands.
        from app.core.config import get_settings

        return str(get_settings().database_url)
    except Exception:
        return os.environ.get("DATABASE_URL", _DEFAULT_DATABASE_URL)


class Base(DeclarativeBase):
    """Declarative base shared by every ORM model."""


# ``future=True`` is implicit in SQLAlchemy 2.0; ``pool_pre_ping`` avoids stale
# connections in long-lived server processes.
engine = create_engine(get_database_url(), pool_pre_ping=True)

SessionLocal = sessionmaker(bind=engine, autoflush=False, expire_on_commit=False)


def get_db() -> Iterator[Session]:
    """FastAPI dependency yielding a request-scoped session."""
    db = SessionLocal()
    try:
        yield db
    finally:
        db.close()
