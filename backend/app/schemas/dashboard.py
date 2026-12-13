"""Response schemas for the dashboard endpoints (R14, R15).

These are *response* models for ``GET /api/dashboard/admin`` and
``GET /api/dashboard/me``. They carry only aggregated, public metadata — counts,
chart series, activity-feed rows, verification/signature summaries, and the
public certificate view (:class:`app.schemas.certificate.CertificateRead`). No
private-key material can appear here (R6.3, R11.5): the dashboard reads only
public columns, and the certificate view it embeds is the same private-key-free
serializer used everywhere else.

The shapes below are the contract the dashboard frontend (task 30) consumes.
"""

from __future__ import annotations

from datetime import datetime

from pydantic import BaseModel

from app.schemas.certificate import CertificateRead


# --- Shared pieces -----------------------------------------------------------


class ChartPoint(BaseModel):
    """One ``(label, value)`` point in a chart series."""

    label: str
    value: int


class ActivityEntryRead(BaseModel):
    """One recent-activity feed row sourced from the audit log (R14.3, R15.2)."""

    id: int
    user_id: int | None
    event_type: str
    description: str
    result: str
    timestamp: datetime


# --- Admin dashboard (R14) ---------------------------------------------------


class AdminCountsRead(BaseModel):
    """Platform-wide headline counts for the admin dashboard (R14.1)."""

    total_users: int
    certificates_issued: int
    valid_certificates: int
    expired_certificates: int
    revoked_certificates: int
    documents_signed: int
    documents_verified: int
    security_alerts: int


class AdminChartsRead(BaseModel):
    """Chart series for the admin dashboard charts (R14.2 data side)."""

    issuance_over_time: list[ChartPoint]
    status_distribution: list[ChartPoint]
    signing_activity: list[ChartPoint]
    alerts_over_time: list[ChartPoint]


class AdminDashboardResponse(BaseModel):
    """Full admin dashboard payload (R14)."""

    counts: AdminCountsRead
    charts: AdminChartsRead
    recent_activity: list[ActivityEntryRead]

    @classmethod
    def from_overview(cls, overview) -> "AdminDashboardResponse":  # noqa: ANN001
        """Build the response from a service :class:`AdminOverview`."""
        c = overview.counts
        ch = overview.charts
        return cls(
            counts=AdminCountsRead(
                total_users=c.total_users,
                certificates_issued=c.certificates_issued,
                valid_certificates=c.valid_certificates,
                expired_certificates=c.expired_certificates,
                revoked_certificates=c.revoked_certificates,
                documents_signed=c.documents_signed,
                documents_verified=c.documents_verified,
                security_alerts=c.security_alerts,
            ),
            charts=AdminChartsRead(
                issuance_over_time=[
                    ChartPoint(label=p.label, value=p.value)
                    for p in ch.issuance_over_time
                ],
                status_distribution=[
                    ChartPoint(label=p.label, value=p.value)
                    for p in ch.status_distribution
                ],
                signing_activity=[
                    ChartPoint(label=p.label, value=p.value)
                    for p in ch.signing_activity
                ],
                alerts_over_time=[
                    ChartPoint(label=p.label, value=p.value)
                    for p in ch.alerts_over_time
                ],
            ),
            recent_activity=[
                ActivityEntryRead(
                    id=a.id,
                    user_id=a.user_id,
                    event_type=a.event_type,
                    description=a.description,
                    result=a.result,
                    timestamp=a.timestamp,
                )
                for a in overview.recent_activity
            ],
        )


# --- User dashboard (R15) ----------------------------------------------------


class SignatureEntryRead(BaseModel):
    """One document the user signed (R15.1)."""

    id: int
    certificate_id: int
    document_sha256: str
    algorithm: str
    signed_at: datetime


class VerificationEntryRead(BaseModel):
    """One of the user's recent verification results (R15.1)."""

    id: int
    certificate_serial: str
    document_sha256: str
    result_label: str
    timestamp: datetime


class UserDashboardResponse(BaseModel):
    """Full user dashboard payload (R15)."""

    valid_certificate_count: int
    certificates: list[CertificateRead]
    signed_documents: list[SignatureEntryRead]
    latest_verifications: list[VerificationEntryRead]
    recent_activity: list[ActivityEntryRead]

    @classmethod
    def from_overview(cls, overview) -> "UserDashboardResponse":  # noqa: ANN001
        """Build the response from a service :class:`UserOverview`."""
        return cls(
            valid_certificate_count=overview.valid_certificate_count,
            certificates=[
                CertificateRead.from_certificate(sc.certificate, sc.status)
                for sc in overview.certificates
            ],
            signed_documents=[
                SignatureEntryRead(
                    id=s.id,
                    certificate_id=s.certificate_id,
                    document_sha256=s.document_sha256,
                    algorithm=s.algorithm,
                    signed_at=s.signed_at,
                )
                for s in overview.signed_documents
            ],
            latest_verifications=[
                VerificationEntryRead(
                    id=v.id,
                    certificate_serial=v.certificate_serial,
                    document_sha256=v.document_sha256,
                    result_label=v.result_label,
                    timestamp=v.timestamp,
                )
                for v in overview.latest_verifications
            ],
            recent_activity=[
                ActivityEntryRead(
                    id=a.id,
                    user_id=a.user_id,
                    event_type=a.event_type,
                    description=a.description,
                    result=a.result,
                    timestamp=a.timestamp,
                )
                for a in overview.recent_activity
            ],
        )
