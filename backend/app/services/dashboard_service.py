"""DashboardService — aggregation for the admin and user dashboards (R14, R15).

This service owns the *read-only* aggregation the dashboard endpoints expose. It
sits above the ORM models and reuses :mod:`app.services.certificate_service` for
status computation so every count respects the canonical precedence
``revoked > expired > valid`` (R7.3): a certificate that is both revoked and past
its expiry is counted once, as ``revoked``, never double-counted.

Two entry points mirror the two dashboards:

* :func:`admin_overview` (R14.1, R14.3) — platform-wide counts (users,
  certificates issued, valid / expired / revoked certificates, documents signed,
  documents verified, and security/AI alerts), chart series (issuance over time,
  distribution by status, signing activity over time, AI alerts over time), and a
  recent-activity feed sourced from the audit log.
* :func:`user_overview` (R15.1, R15.2) — the caller's own certificates (with
  computed status), their count of valid certificates, the documents they signed,
  their latest verifications, and a recent-activity feed limited to that user's
  audit events (ownership-scoped).

All aggregation runs against the live database and returns plain dataclasses the
router serializes with Pydantic response models. Nothing here touches private-key
material: every table read holds only public metadata (R6.3, R11.5).
"""

from __future__ import annotations

from collections import Counter
from dataclasses import dataclass, field
from datetime import datetime, timezone

from sqlalchemy.orm import Session

from app.models.ai_alert import AIAlert
from app.models.audit_log import AuditLog
from app.models.certificate import Certificate
from app.models.digital_signature import DigitalSignature
from app.models.user import User
from app.models.verification_record import VerificationRecord
from app.services import certificate_service
from app.services.certificate_service import (
    STATUS_EXPIRED,
    STATUS_REVOKED,
    STATUS_VALID,
    CertificateStatus,
)

# Default sizes for the recent-activity feed and latest-verifications list. Kept
# bounded so a dashboard payload can never grow without limit.
_DEFAULT_ACTIVITY_LIMIT = 20
_DEFAULT_VERIFICATION_LIMIT = 10


# --- Value objects -----------------------------------------------------------


@dataclass(frozen=True)
class AdminCounts:
    """Platform-wide counts for the admin dashboard (R14.1).

    ``valid`` / ``expired`` / ``revoked`` are a partition of ``certificates_issued``
    under the status precedence ``revoked > expired > valid`` (R7.3), so they sum
    to ``certificates_issued``. ``security_alerts`` is the number of AI alerts
    raised for elevated-risk requests (R13.2).
    """

    total_users: int
    certificates_issued: int
    valid_certificates: int
    expired_certificates: int
    revoked_certificates: int
    documents_signed: int
    documents_verified: int
    security_alerts: int


@dataclass(frozen=True)
class ChartPoint:
    """One ``(label, value)`` point in a chart series."""

    label: str
    value: int


@dataclass(frozen=True)
class AdminCharts:
    """Chart series backing the admin dashboard charts (R14.2 data side).

    The endpoint provides the *series data*; the frontend (task 30) renders the
    actual Recharts charts. ``issuance_over_time`` buckets certificate issuance by
    day, ``status_distribution`` is the valid/expired/revoked split,
    ``signing_activity`` buckets signatures by day, and ``alerts_over_time``
    buckets AI alerts by day.
    """

    issuance_over_time: list[ChartPoint]
    status_distribution: list[ChartPoint]
    signing_activity: list[ChartPoint]
    alerts_over_time: list[ChartPoint]


@dataclass(frozen=True)
class ActivityEntry:
    """One recent-activity feed row sourced from the audit log (R14.3, R15.2)."""

    id: int
    user_id: int | None
    event_type: str
    description: str
    result: str
    timestamp: datetime


@dataclass(frozen=True)
class VerificationEntry:
    """One of the user's recent verification results (R15.1)."""

    id: int
    certificate_serial: str
    document_sha256: str
    result_label: str
    timestamp: datetime


@dataclass(frozen=True)
class SignatureEntry:
    """One document the user signed (R15.1)."""

    id: int
    certificate_id: int
    document_sha256: str
    algorithm: str
    signed_at: datetime


@dataclass(frozen=True)
class AdminOverview:
    """Full admin dashboard payload (R14)."""

    counts: AdminCounts
    charts: AdminCharts
    recent_activity: list[ActivityEntry]


@dataclass(frozen=True)
class UserOverview:
    """Full user dashboard payload (R15)."""

    valid_certificate_count: int
    certificates: list = field(default_factory=list)  # list[Certificate] + status
    signed_documents: list[SignatureEntry] = field(default_factory=list)
    latest_verifications: list[VerificationEntry] = field(default_factory=list)
    recent_activity: list[ActivityEntry] = field(default_factory=list)


@dataclass(frozen=True)
class ScopedCertificate:
    """A certificate paired with its computed status for the user dashboard."""

    certificate: Certificate
    status: CertificateStatus


# --- Helpers -----------------------------------------------------------------


def _day_label(value: datetime) -> str:
    """Return the UTC calendar-day label (``YYYY-MM-DD``) for ``value``.

    Timestamps are normalised to UTC first so the bucketing is stable regardless
    of whether the stored value is naive (SQLite) or timezone-aware.
    """
    if value.tzinfo is None:
        value = value.replace(tzinfo=timezone.utc)
    else:
        value = value.astimezone(timezone.utc)
    return value.date().isoformat()


def _bucket_by_day(timestamps: list[datetime]) -> list[ChartPoint]:
    """Bucket ``timestamps`` into per-day counts, ordered oldest day first."""
    counts: Counter[str] = Counter(_day_label(ts) for ts in timestamps)
    return [ChartPoint(label=label, value=counts[label]) for label in sorted(counts)]


def _status_counts(
    db: Session, certificates: list[Certificate], *, now: datetime
) -> Counter[CertificateStatus]:
    """Count certificates by computed status under the canonical precedence.

    Each certificate's live status is computed via
    :func:`certificate_service.status_of`, so revocation beats expiry
    (``revoked > expired > valid``, R7.3) and no certificate is counted twice.
    """
    counter: Counter[CertificateStatus] = Counter()
    for cert in certificates:
        counter[certificate_service.status_of(db, cert, now=now)] += 1
    return counter


# --- Admin dashboard (R14) ---------------------------------------------------


def admin_overview(
    db: Session,
    *,
    now: datetime | None = None,
    activity_limit: int = _DEFAULT_ACTIVITY_LIMIT,
) -> AdminOverview:
    """Aggregate the platform-wide admin dashboard payload (R14.1–R14.3).

    Computes the eight headline counts, four chart series, and the recent-activity
    feed. Certificate status counts respect the ``revoked > expired > valid``
    precedence (R7.3) because they are derived from
    :func:`certificate_service.status_of`, which reads CRL membership and expiry.
    """
    current = now or datetime.now(timezone.utc)

    certificates = db.query(Certificate).all()
    status_counter = _status_counts(db, certificates, now=current)

    total_users = db.query(User).count()
    documents_signed = db.query(DigitalSignature).count()
    documents_verified = db.query(VerificationRecord).count()
    security_alerts = db.query(AIAlert).count()

    counts = AdminCounts(
        total_users=total_users,
        certificates_issued=len(certificates),
        valid_certificates=status_counter[STATUS_VALID],
        expired_certificates=status_counter[STATUS_EXPIRED],
        revoked_certificates=status_counter[STATUS_REVOKED],
        documents_signed=documents_signed,
        documents_verified=documents_verified,
        security_alerts=security_alerts,
    )

    charts = AdminCharts(
        issuance_over_time=_bucket_by_day([c.issued_at for c in certificates]),
        status_distribution=[
            ChartPoint(label=STATUS_VALID, value=status_counter[STATUS_VALID]),
            ChartPoint(label=STATUS_EXPIRED, value=status_counter[STATUS_EXPIRED]),
            ChartPoint(label=STATUS_REVOKED, value=status_counter[STATUS_REVOKED]),
        ],
        signing_activity=_bucket_by_day(
            [s.signed_at for s in db.query(DigitalSignature).all()]
        ),
        alerts_over_time=_bucket_by_day(
            [a.created_at for a in db.query(AIAlert).all()]
        ),
    )

    recent_rows = (
        db.query(AuditLog)
        .order_by(AuditLog.created_at.desc(), AuditLog.id.desc())
        .limit(max(1, activity_limit))
        .all()
    )
    recent_activity = [
        ActivityEntry(
            id=row.id,
            user_id=row.user_id,
            event_type=row.event_type,
            description=row.description,
            result=row.result,
            timestamp=row.created_at,
        )
        for row in recent_rows
    ]

    return AdminOverview(
        counts=counts, charts=charts, recent_activity=recent_activity
    )


# --- User dashboard (R15) ----------------------------------------------------


def user_overview(
    db: Session,
    user: User,
    *,
    now: datetime | None = None,
    activity_limit: int = _DEFAULT_ACTIVITY_LIMIT,
    verification_limit: int = _DEFAULT_VERIFICATION_LIMIT,
) -> UserOverview:
    """Aggregate ``user``'s own dashboard payload, ownership-scoped (R15.1, R15.2).

    Every list is restricted to the caller: their certificates, the documents
    they signed, their latest verifications, and a recent-activity feed drawn
    only from audit entries whose ``user_id`` is this user. No other user's data
    can appear here. The valid-certificate count uses
    :func:`certificate_service.status_of` so it respects status precedence.
    """
    current = now or datetime.now(timezone.utc)

    cert_rows = (
        db.query(Certificate)
        .filter(Certificate.user_id == user.id)
        .order_by(Certificate.issued_at.desc(), Certificate.id.desc())
        .all()
    )
    scoped_certs = [
        ScopedCertificate(
            certificate=cert,
            status=certificate_service.status_of(db, cert, now=current),
        )
        for cert in cert_rows
    ]
    valid_count = sum(1 for sc in scoped_certs if sc.status == STATUS_VALID)

    signature_rows = (
        db.query(DigitalSignature)
        .filter(DigitalSignature.user_id == user.id)
        .order_by(DigitalSignature.signed_at.desc(), DigitalSignature.id.desc())
        .all()
    )
    signed_documents = [
        SignatureEntry(
            id=s.id,
            certificate_id=s.certificate_id,
            document_sha256=s.document_sha256,
            algorithm=s.algorithm,
            signed_at=s.signed_at,
        )
        for s in signature_rows
    ]

    verification_rows = (
        db.query(VerificationRecord)
        .filter(VerificationRecord.user_id == user.id)
        .order_by(VerificationRecord.created_at.desc(), VerificationRecord.id.desc())
        .limit(max(1, verification_limit))
        .all()
    )
    latest_verifications = [
        VerificationEntry(
            id=v.id,
            certificate_serial=v.certificate_serial,
            document_sha256=v.document_sha256,
            result_label=v.result_label,
            timestamp=v.created_at,
        )
        for v in verification_rows
    ]

    activity_rows = (
        db.query(AuditLog)
        .filter(AuditLog.user_id == user.id)
        .order_by(AuditLog.created_at.desc(), AuditLog.id.desc())
        .limit(max(1, activity_limit))
        .all()
    )
    recent_activity = [
        ActivityEntry(
            id=row.id,
            user_id=row.user_id,
            event_type=row.event_type,
            description=row.description,
            result=row.result,
            timestamp=row.created_at,
        )
        for row in activity_rows
    ]

    return UserOverview(
        valid_certificate_count=valid_count,
        certificates=scoped_certs,
        signed_documents=signed_documents,
        latest_verifications=latest_verifications,
        recent_activity=recent_activity,
    )
