"""Append-only audit service (R16).

The audit log is the platform's tamper-evident record of security-relevant
events (R16.1). Every mutating service — registration, login, issuance,
signing, verification, revocation, AI alerting — calls :func:`record_event`
to persist exactly one :class:`~app.models.audit_log.AuditLog` row describing
what happened and whether it succeeded.

Design decisions
----------------
* **Append-only.** The service only ever *inserts* rows. It never updates or
  deletes an existing entry, so the audit trail is immutable from the
  application's point of view. There is no public update/delete surface here;
  callers get a single verb, :func:`record_event`.
* **Field completeness (R16.2 / Property 29).** Every entry carries a non-empty
  ``event_type``, ``description``, and ``result``, a server-assigned
  ``created_at`` timestamp, and the related ``user_id`` *where applicable*. The
  writer validates the three string fields up front and raises
  :class:`ValueError` rather than silently persisting a blank — a blank audit
  entry is worse than a loud failure. ``user_id`` is intentionally optional
  because some audited events (anonymous login attempts, system/bootstrap
  actions) have no associated user; the column is nullable by design.
* **Timestamp ownership.** The ``created_at`` value is produced by the writer
  (via an explicit UTC ``now`` default) so an entry always has a timestamp as
  soon as it is flushed, without depending on a database ``server_default``
  round-trip. This keeps the completeness invariant true even against an
  in-memory SQLite test database that would not otherwise populate
  ``server_default`` until commit/refresh.
* **No FastAPI/DB coupling in the decision logic.** The service takes a
  :class:`~sqlalchemy.orm.Session`, so it is reusable by every other service
  and directly testable without a running server.

The canonical event-type names are enumerated across the requirements
(``user_registered``, ``login``, ``logout``, ``profile_updated``,
``certificate_requested``, ``certificate_issued``, ``certificate_revoked``,
``document_signed``, ``document_verified``, ``ai_alert_generated``). They are
exposed here as constants for call-site consistency, but the writer does not
restrict ``event_type`` to this set: new audited events may be added by later
tasks without touching this module.
"""

from __future__ import annotations

from datetime import datetime, timezone
from typing import Final

from sqlalchemy.orm import Session

from app.models.audit_log import AuditLog

# Canonical operation results (R16.2). Audited events either succeed or fail;
# every mutating failure still writes an entry with ``result = failure`` (design
# "All mutating failures still write an Audit Log entry").
RESULT_SUCCESS: Final = "success"
RESULT_FAILURE: Final = "failure"

# Canonical event-type names drawn from the acceptance criteria. Provided for
# call-site consistency; the writer does not enforce membership so later tasks
# can introduce additional audited events freely.
EVENT_USER_REGISTERED: Final = "user_registered"
EVENT_LOGIN: Final = "login"
EVENT_LOGOUT: Final = "logout"
EVENT_PROFILE_UPDATED: Final = "profile_updated"
EVENT_CERTIFICATE_REQUESTED: Final = "certificate_requested"
EVENT_CERTIFICATE_ISSUED: Final = "certificate_issued"
EVENT_CERTIFICATE_REVOKED: Final = "certificate_revoked"
EVENT_DOCUMENT_SIGNED: Final = "document_signed"
EVENT_DOCUMENT_VERIFIED: Final = "document_verified"
EVENT_AI_ALERT_GENERATED: Final = "ai_alert_generated"


def _utcnow() -> datetime:
    """Return the current UTC time as a timezone-aware datetime.

    Isolated so the writer owns a single source of "now", which keeps the
    completeness invariant (every entry has a timestamp) independent of any
    database ``server_default`` behaviour.
    """
    return datetime.now(timezone.utc)


def _require_nonempty(name: str, value: str) -> str:
    """Return ``value`` stripped of surrounding whitespace, or raise.

    A blank or whitespace-only value for a required audit field is rejected with
    :class:`ValueError`. Persisting an entry with an empty ``event_type``,
    ``description``, or ``result`` would violate R16.2, so the writer refuses to
    create one.
    """
    if not isinstance(value, str) or not value.strip():
        raise ValueError(f"audit entry field '{name}' must be a non-empty string")
    return value.strip()


def record_event(
    db: Session,
    *,
    event_type: str,
    description: str,
    result: str,
    user_id: int | None = None,
    now: datetime | None = None,
    commit: bool = True,
) -> AuditLog:
    """Append one audit entry and return it (R16.1, R16.2).

    Parameters
    ----------
    db:
        The active SQLAlchemy session to write through.
    event_type:
        Non-empty event name (e.g. ``"login"``). See the ``EVENT_*`` constants.
    description:
        Non-empty human-readable description of what occurred.
    result:
        Non-empty operation result, conventionally ``"success"`` or
        ``"failure"`` (see the ``RESULT_*`` constants).
    user_id:
        The related user id, or ``None`` for events with no associated user
        (anonymous/system actions). This is the "where applicable" clause of
        R16.2.
    now:
        Optional explicit timestamp (timezone-aware UTC). Defaults to the
        current UTC time. Exposed for deterministic testing.
    commit:
        When ``True`` (default) the entry is committed and refreshed so the
        returned object is fully populated. When ``False`` the entry is only
        flushed, letting a calling service bundle the audit write into its own
        transaction and commit atomically with the state change it records.

    Returns
    -------
    AuditLog
        The persisted entry, guaranteed to have a non-empty ``event_type``,
        ``description``, and ``result``, and a populated ``created_at``.

    Raises
    ------
    ValueError
        If ``event_type``, ``description``, or ``result`` is empty/whitespace.
    """
    event_type = _require_nonempty("event_type", event_type)
    description = _require_nonempty("description", description)
    result = _require_nonempty("result", result)

    timestamp = now or _utcnow()
    if timestamp.tzinfo is None:
        timestamp = timestamp.replace(tzinfo=timezone.utc)

    entry = AuditLog(
        user_id=user_id,
        event_type=event_type,
        description=description,
        result=result,
        created_at=timestamp,
    )
    db.add(entry)
    if commit:
        db.commit()
        db.refresh(entry)
    else:
        db.flush()
    return entry


def list_events(
    db: Session,
    *,
    limit: int = 100,
    offset: int = 0,
) -> list[AuditLog]:
    """Return audit entries most-recent first for the admin query (R16.3).

    Ordered by ``created_at`` descending (ties broken by descending ``id`` so
    entries written in the same instant keep a stable, insertion-reverse order).
    ``limit`` is clamped to a sane maximum so an admin query can never ask for an
    unbounded result set; ``offset`` supports simple pagination.
    """
    safe_limit = max(1, min(int(limit), 500))
    safe_offset = max(0, int(offset))
    return list(
        db.query(AuditLog)
        .order_by(AuditLog.created_at.desc(), AuditLog.id.desc())
        .offset(safe_offset)
        .limit(safe_limit)
        .all()
    )
