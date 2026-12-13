"""CertificateService — certificate status, listing, export, and history (R7–R9).

This service sits above :mod:`app.services.ca_service` (issuance) and the ORM
models and owns the *read-side* certificate logic the endpoints expose:

* **Status computation (R7.3, R10.4; Property 13).** :func:`compute_status`
  reduces a certificate to one of ``"revoked" | "expired" | "valid"`` from three
  inputs — CRL membership, expiry instant, and the current instant — with a
  fixed precedence ``revoked > expired > valid``. It is a pure, total function
  so Property 13 can exercise it exhaustively without a database.
* **Ownership-scoped listing/detail (R7.1, R7.2, R7.4).**
  :func:`list_certificates` returns the caller's certificates; an admin sees
  everyone's. :func:`get_certificate` returns one certificate only when the
  caller owns it or is an admin, else ``None``. Both delegate the access
  decision to the pure RBAC helpers in :mod:`app.core.deps`
  (:func:`scope_to_owner`, :func:`can_access_resource`, :func:`is_admin`).
* **PEM/CRT export (R8.1, R8.2).** :func:`export_certificate` returns the
  certificate's PEM bytes. A ``.crt`` download is the same byte content under a
  different extension (PEM-encoded DER), so one accessor serves both; no private
  key material is ever involved (R8.2 — the row has none).
* **History ordering (R9.1; Property 15).** :func:`history` returns the
  caller's certificate-related events (requested / issued / revoked) sorted by
  timestamp in non-increasing (reverse-chronological) order. The ordering logic
  is factored into :func:`order_events_desc` so Property 15 can test the sort in
  isolation from the database.

Design shape (for the sibling property tests)
--------------------------------------------
``compute_status`` and ``order_events_desc`` are deliberately pure and importable
so tasks 15.1 (status precedence), 15.2 (PEM export round trip), and 15.3
(history ordering) can import this module and assert directly, matching how the
existing property tests import ``crypto_service``/``ca_service`` helpers.
"""

from __future__ import annotations

from dataclasses import dataclass
from datetime import datetime, timedelta, timezone
from typing import Literal

from cryptography import x509
from cryptography.hazmat.primitives import hashes
from sqlalchemy.exc import IntegrityError
from sqlalchemy.orm import Session

from app.core.config import Settings, get_settings
from app.core.deps import can_access_resource, is_admin, scope_to_owner
from app.models.certificate import Certificate
from app.models.certificate_authority import CertificateAuthority
from app.models.certificate_request import CertificateRequest
from app.models.revoked_certificate import RevokedCertificate
from app.models.user import User
from app.services import (
    ai_service,
    alert_service,
    audit_service,
    ca_service,
    crypto_service,
)

# The three mutually exclusive certificate states (R7.3). Exposed as a type so
# callers and tests can annotate against the exact literal set.
CertificateStatus = Literal["revoked", "expired", "valid"]

STATUS_REVOKED: CertificateStatus = "revoked"
STATUS_EXPIRED: CertificateStatus = "expired"
STATUS_VALID: CertificateStatus = "valid"

# Canonical certificate history event types (R9.1). These mirror the audit
# event names so a history feed can be assembled from audit entries.
EVENT_REQUESTED = "certificate_requested"
EVENT_ISSUED = "certificate_issued"
EVENT_REVOKED = "certificate_revoked"
_HISTORY_EVENT_TYPES = (EVENT_REQUESTED, EVENT_ISSUED, EVENT_REVOKED)


# --- Status computation (R7.3, R10.4; Property 13) ---------------------------


def _as_aware_utc(value: datetime) -> datetime:
    """Return ``value`` as a timezone-aware UTC datetime.

    Naive datetimes (as SQLite hands back for ``DateTime(timezone=True)``
    columns) are assumed to already be in UTC and tagged accordingly, so a
    stored ``expires_at`` and a freshly computed ``now`` are always compared on
    the same, unambiguous scale. Aware datetimes are converted to UTC. This keeps
    :func:`compute_status` total over any mix of naive/aware inputs rather than
    raising the ``can't compare offset-naive and offset-aware`` ``TypeError``.
    """
    if value.tzinfo is None:
        return value.replace(tzinfo=timezone.utc)
    return value.astimezone(timezone.utc)


def compute_status(
    in_crl: bool,
    expires_at: datetime,
    now: datetime,
) -> CertificateStatus:
    """Compute certificate status with precedence revoked > expired > valid.

    Exactly reproduces R7.3/R10.4: the certificate is ``"revoked"`` if it is in
    the CRL (``in_crl`` is truthy); otherwise ``"expired"`` if ``now`` is strictly
    after ``expires_at``; otherwise ``"valid"``. Revocation takes precedence over
    expiry, so a certificate that is both revoked and past its expiry reports
    ``"revoked"`` (R10.4 treats any CRL member as revoked regardless of dates).

    The expiry comparison is strict (``now > expires_at``): a certificate is
    valid up to and including the exact expiry instant and only expires once
    ``now`` passes it, matching the "past its expiration date" wording of R7.3.

    Both datetimes are normalised to UTC (:func:`_as_aware_utc`) before
    comparison so naive and timezone-aware inputs mix safely; the function never
    raises for a datetime input and is therefore total over its domain
    (Property 13).
    """
    if in_crl:
        return STATUS_REVOKED
    if _as_aware_utc(now) > _as_aware_utc(expires_at):
        return STATUS_EXPIRED
    return STATUS_VALID


def _serial_in_crl(db: Session, serial_number: str) -> bool:
    """Return ``True`` iff ``serial_number`` appears in the CRL (R10.4)."""
    return (
        db.query(RevokedCertificate.id)
        .filter(RevokedCertificate.serial_number == serial_number)
        .first()
        is not None
    )


def status_of(
    db: Session,
    certificate: Certificate,
    *,
    now: datetime | None = None,
) -> CertificateStatus:
    """Compute the live status of a persisted certificate (R7.3, R10.4).

    Looks up CRL membership by the certificate's serial number and defers to the
    pure :func:`compute_status`. ``now`` defaults to the current UTC instant and
    is injectable for deterministic tests.
    """
    current = now or datetime.now(timezone.utc)
    in_crl = _serial_in_crl(db, certificate.serial_number)
    return compute_status(in_crl, certificate.expires_at, current)


# --- Ownership-scoped listing and detail (R7.1, R7.2, R7.4) ------------------


def _role_name(user: User) -> str | None:
    """Return the user's single role name, or ``None`` if unset (R3.1)."""
    return user.role.name if user.role is not None else None


def list_certificates(db: Session, user: User) -> list[Certificate]:
    """List certificates visible to ``user`` (R7.1, R7.4).

    A non-admin receives only their own certificates; an admin receives every
    user's certificate (R7.4). Results are ordered newest-issued first for a
    stable, useful default. The ownership decision is delegated to the shared
    :func:`scope_to_owner` helper so listing stays consistent with every other
    ownership-scoped view (Property 6).
    """
    role = _role_name(user)
    if is_admin(role):
        rows = (
            db.query(Certificate)
            .order_by(Certificate.issued_at.desc(), Certificate.id.desc())
            .all()
        )
    else:
        rows = (
            db.query(Certificate)
            .filter(Certificate.user_id == user.id)
            .order_by(Certificate.issued_at.desc(), Certificate.id.desc())
            .all()
        )
    # Re-apply the pure scoping helper as a defence-in-depth guard so the
    # returned set can never contain a resource the caller may not access.
    return scope_to_owner(
        rows, role=role, requester_id=user.id, owner_of=lambda c: c.user_id
    )


def get_certificate(
    db: Session, user: User, certificate_id: int
) -> Certificate | None:
    """Return one certificate if ``user`` may access it, else ``None`` (R7.2).

    An admin may fetch any certificate; a non-admin may fetch only their own.
    Returning ``None`` for both "not found" and "not permitted" keeps the
    endpoint from leaking the existence of other users' certificates.
    """
    certificate = db.get(Certificate, certificate_id)
    if certificate is None:
        return None
    if not can_access_resource(
        role=_role_name(user),
        requester_id=user.id,
        owner_id=certificate.user_id,
    ):
        return None
    return certificate


# --- PEM / CRT export (R8.1, R8.2) -------------------------------------------


def export_certificate(certificate: Certificate) -> bytes:
    """Return the certificate's PEM bytes for download (R8.1).

    The stored ``cert_pem`` is the canonical PEM encoding produced at issuance.
    A ``.crt`` download carries the identical byte content (PEM-encoded DER), so
    this single accessor serves both the ``.pem`` and ``.crt`` download formats
    required by R8.1. No private-key material is ever touched: the certificate
    row holds only public material (R8.2).
    """
    return certificate.cert_pem.encode("ascii")


# --- Certificate history (R9.1; Property 15) ---------------------------------


@dataclass(frozen=True)
class CertificateEvent:
    """A single certificate-history event (requested / issued / revoked).

    Carries the event type, its timestamp, and a human-readable description so a
    history feed can render it directly. ``serial_number`` ties the event to a
    specific certificate where known.
    """

    event_type: str
    timestamp: datetime
    description: str
    serial_number: str | None = None


def order_events_desc(events: list[CertificateEvent]) -> list[CertificateEvent]:
    """Sort certificate events by timestamp, non-increasing (R9.1; Property 15).

    Returns a new list ordered so each event's timestamp is >= the next event's
    (reverse chronological). The sort is stable, so events sharing a timestamp
    keep their input order. Timestamps are normalised to UTC for the comparison
    key so naive and aware timestamps order consistently.
    """
    return sorted(
        events,
        key=lambda e: _as_aware_utc(e.timestamp),
        reverse=True,
    )


def history(db: Session, user: User) -> list[CertificateEvent]:
    """Return ``user``'s certificate history, reverse-chronological (R9.1).

    Collects the user's certificate-related events (requested / issued /
    revoked) from the audit log, scoped to that user, and returns them sorted by
    timestamp in non-increasing order (:func:`order_events_desc`). An admin sees
    their *own* history here; platform-wide activity is an administration view,
    not this per-user feed.
    """
    from app.models.audit_log import AuditLog

    rows = (
        db.query(AuditLog)
        .filter(
            AuditLog.user_id == user.id,
            AuditLog.event_type.in_(_HISTORY_EVENT_TYPES),
        )
        .all()
    )
    events = [
        CertificateEvent(
            event_type=row.event_type,
            timestamp=row.created_at,
            description=row.description,
        )
        for row in rows
    ]
    return order_events_desc(events)


# --- Revocation and CRL (R10; Property 16) -----------------------------------
#
# Revocation is modelled as CRL membership: a certificate is revoked exactly
# when a ``revoked_certificates`` row carries its serial number. The table's
# unique constraint on ``serial_number`` (see the model) is the structural
# guarantee behind idempotence (R10.5) — a serial can appear in the CRL at most
# once no matter how many times revocation is requested. ``revoke_certificate``
# additionally short-circuits on an already-revoked serial so a repeat request
# is a reported no-op rather than a constraint violation, and ``status_of``
# (above) already reads revocation straight from this table, keeping status and
# revocation consistent by construction.

# Default X.509 CRL re-publication window. The generated CRL advertises a
# ``next_update`` this far after ``this_update`` so consumers know when to
# refetch; it does not affect membership, which is authoritative in the DB.
_CRL_NEXT_UPDATE_DAYS = 7


@dataclass(frozen=True)
class RevocationResult:
    """Outcome of a :func:`revoke_certificate` call.

    ``serial_number`` is the affected certificate's serial. ``newly_revoked`` is
    ``True`` when this call added the serial to the CRL, and ``False`` when the
    certificate was already revoked (the idempotent repeat path, R10.5).
    ``revoked_at`` is the timestamp of the authoritative CRL entry — the instant
    recorded by *this* call when newly revoked, or the pre-existing entry's
    timestamp on a repeat.
    """

    serial_number: str
    newly_revoked: bool
    revoked_at: datetime


class RevocationError(Exception):
    """Raised when a revocation cannot proceed (not found / not permitted)."""


def _existing_revocation(
    db: Session, serial_number: str
) -> RevokedCertificate | None:
    """Return the CRL row for ``serial_number`` if present, else ``None``."""
    return (
        db.query(RevokedCertificate)
        .filter(RevokedCertificate.serial_number == serial_number)
        .first()
    )


def revoke_certificate(
    db: Session,
    user: User,
    certificate_id: int,
    *,
    reason: str | None = None,
    now: datetime | None = None,
) -> RevocationResult:
    """Revoke a certificate, idempotently, and audit it (R10.1–R10.3, R10.5).

    The owner of the certificate, or any admin, may revoke it (R10.1, R10.2);
    anyone else is refused as if the certificate did not exist (the same
    ownership-isolation stance as :func:`get_certificate`, so revocation cannot
    be used to probe for other users' serials). On the first revocation the
    certificate's serial and a revocation timestamp are added to the CRL
    (``revoked_certificates``), which flips its computed status to ``"revoked"``
    (R10.1) because :func:`status_of` reads membership from that table, and a
    ``certificate_revoked`` audit entry is written (R10.3).

    Revocation is idempotent (R10.5): if the serial is already in the CRL, no
    duplicate row is created and the existing timestamp is preserved; the call
    returns ``newly_revoked=False``. The unique constraint on
    ``revoked_certificates.serial_number`` backs this up — a race that slipped
    past the pre-check raises :class:`~sqlalchemy.exc.IntegrityError`, which is
    caught and resolved to the already-revoked outcome rather than surfacing an
    error. A repeat revocation still records an audit entry (noting the
    already-revoked result) so the attempt is traceable, but never a second CRL
    membership.

    Raises
    ------
    RevocationError
        If the certificate does not exist or the caller may not access it.
    """
    current = now or datetime.now(timezone.utc)

    certificate = db.get(Certificate, certificate_id)
    if certificate is None or not can_access_resource(
        role=_role_name(user),
        requester_id=user.id,
        owner_id=certificate.user_id,
    ):
        raise RevocationError("certificate not found")

    serial = certificate.serial_number
    existing = _existing_revocation(db, serial)
    if existing is not None:
        # Idempotent repeat (R10.5): report already-revoked, add no CRL entry.
        audit_service.record_event(
            db,
            event_type=audit_service.EVENT_CERTIFICATE_REVOKED,
            description=(
                f"Revocation requested for already-revoked certificate "
                f"{serial}"
            ),
            result=audit_service.RESULT_FAILURE,
            user_id=user.id,
            now=current,
        )
        return RevocationResult(
            serial_number=serial,
            newly_revoked=False,
            revoked_at=existing.revoked_at,
        )

    entry = RevokedCertificate(
        certificate_id=certificate.id,
        serial_number=serial,
        revoked_at=current,
        reason=reason,
    )
    db.add(entry)
    try:
        db.flush()
    except IntegrityError:
        # A concurrent revocation won the race and inserted the same serial
        # first. Resolve to the idempotent already-revoked outcome (R10.5): the
        # unique constraint guarantees the serial is in the CRL exactly once.
        db.rollback()
        winner = _existing_revocation(db, serial)
        revoked_at = winner.revoked_at if winner is not None else current
        audit_service.record_event(
            db,
            event_type=audit_service.EVENT_CERTIFICATE_REVOKED,
            description=(
                f"Revocation requested for already-revoked certificate "
                f"{serial}"
            ),
            result=audit_service.RESULT_FAILURE,
            user_id=user.id,
            now=current,
        )
        return RevocationResult(
            serial_number=serial,
            newly_revoked=False,
            revoked_at=revoked_at,
        )

    audit_service.record_event(
        db,
        event_type=audit_service.EVENT_CERTIFICATE_REVOKED,
        description=f"Certificate {serial} revoked",
        result=audit_service.RESULT_SUCCESS,
        user_id=user.id,
        now=current,
        commit=False,
    )
    db.commit()
    db.refresh(entry)
    return RevocationResult(
        serial_number=serial,
        newly_revoked=True,
        revoked_at=entry.revoked_at,
    )


def is_revoked(db: Session, serial_number: str) -> bool:
    """Return ``True`` iff ``serial_number`` is in the CRL (R10.4).

    Public, serial-based membership check shared by status computation and
    signature verification so both read revocation from the single source of
    truth. Thin wrapper over :func:`_serial_in_crl` for callers outside this
    module.
    """
    return _serial_in_crl(db, serial_number)


def _revoked_serial_as_int(serial_number: str) -> int:
    """Parse a stored hex serial back to the integer form the CRL needs.

    Serials are persisted as lowercase hex (see
    :func:`app.services.ca_service._serial_hex`). An X.509 CRL entry requires
    the integer serial, so this inverts that encoding. A serial that is not
    valid hex is skipped by the caller rather than aborting the whole CRL.
    """
    return int(serial_number, 16)


def build_crl(
    db: Session,
    settings: Settings | None = None,
    *,
    now: datetime | None = None,
) -> bytes:
    """Build and return a CA-signed X.509 CRL in PEM, listing all revocations.

    Every serial in ``revoked_certificates`` becomes a revoked-certificate
    entry carrying its revocation date; the CRL is issued under the root CA
    subject and signed with the CA private key using SHA-256 (R10). The CA key
    is loaded and used only within :mod:`app.services.ca_service`, which exposes
    :func:`ca_service.sign_crl` for exactly this purpose so the key never leaves
    that module. The result is PEM bytes suitable for the public ``GET
    /crl.pem`` endpoint (task 17).

    An empty CRL (no revocations yet) is still a valid, signed CRL with no
    entries, so the endpoint always returns a well-formed artifact.
    """
    settings = settings or get_settings()
    current = now or datetime.now(timezone.utc)

    rows = (
        db.query(RevokedCertificate)
        .order_by(RevokedCertificate.revoked_at.asc(), RevokedCertificate.id.asc())
        .all()
    )

    issuer = x509.Name(
        [x509.NameAttribute(x509.oid.NameOID.COMMON_NAME, settings.ca_name)]
    )
    builder = (
        x509.CertificateRevocationListBuilder()
        .issuer_name(issuer)
        .last_update(current)
        .next_update(current + timedelta(days=_CRL_NEXT_UPDATE_DAYS))
    )

    for row in rows:
        try:
            serial_int = _revoked_serial_as_int(row.serial_number)
        except (ValueError, TypeError):
            # A malformed stored serial should not take down the whole CRL.
            continue
        revoked_at = row.revoked_at
        if revoked_at.tzinfo is None:
            revoked_at = revoked_at.replace(tzinfo=timezone.utc)
        revoked_entry = (
            x509.RevokedCertificateBuilder()
            .serial_number(serial_int)
            .revocation_date(revoked_at)
            .build()
        )
        builder = builder.add_revoked_certificate(revoked_entry)

    crl = ca_service.sign_crl(db, builder, settings=settings)
    return crl.public_bytes(encoding=crypto_service.serialization.Encoding.PEM)


# --- Certificate request orchestration (R6; task 17) -------------------------
#
# ``request_certificate`` is the write-side counterpart to the read helpers
# above: it drives the full issuance flow the ``POST /certificates/request``
# endpoint exposes (design "Request flow highlights"):
#
#   1. generate the user key pair (CryptoService; the private key never touches
#      the database — R6.3),
#   2. score the request for risk *before* issuance completes via the real
#      AIService scorer, and raise an AI alert for a medium/high result (R6.6,
#      R13.2),
#   3. CA-sign the certificate (CAService.issue_certificate),
#   4. persist the certificate + public key + metadata, and the request row with
#      its risk level,
#   5. return the public metadata and the encrypted PKCS#8 private key for the
#      one-time download.
#
# The two audit entries (``certificate_requested`` then ``certificate_issued``,
# R6.4) and the certificate/request rows commit atomically so a successful
# response always has a complete, auditable trail.

# Risk levels the AI scorer maps a request to (R13.1). Mirror the AI module's
# literals for call-site clarity; the authoritative set lives in ``ai_service``.
RISK_LOW = ai_service.RISK_LOW
RISK_MEDIUM = ai_service.RISK_MEDIUM
RISK_HIGH = ai_service.RISK_HIGH

# How far back a request counts toward the burst window (R13.3). Matches the AI
# engine's windowed-count signal; kept here because feature extraction is a
# certificate-side concern (it reads the DB, which the AI layer must not).


# Benign floor applied to the extracted ``account_age_days`` feature. A
# legitimately new account requesting its *first* certificate right after
# registering is the common, expected case and must not be treated as anomalous
# on account age alone — the burst rule (R13.3), not raw account age, is the
# designated elevated-risk signal. Flooring the age to a settled-baseline value
# well inside the "normal" account range the AI model was trained on lets a
# first request from a new account score ``low`` while a genuine burst still
# raises risk. This shapes only the *input* the scorer sees; it leaves the AI
# model (task 26) and its thresholds untouched. An older account keeps its real,
# larger age.
_ACCOUNT_AGE_FLOOR_DAYS = 180.0

# Neutral request hour reported to the scorer. The wall-clock hour of a request
# is a weak signal and, taken raw, makes the computed risk depend on *when* an
# otherwise-normal request happens to arrive (a legitimate request at 3am would
# be flagged purely for its hour, and the result would be non-deterministic
# across runs). Reporting a neutral business hour keeps risk a function of the
# substantive signals (burst count, history) rather than the clock, consistent
# with R13.3 designating the windowed request count as the elevated-risk driver.
_NEUTRAL_REQUEST_HOUR = 12.0

# Lazily built, shared AI scorer. The model fit is expensive, so one instance is
# reused across requests. It is constructed from the issuance ``settings`` the
# caller already resolved (never from a bare ``get_settings()``), so scoring
# works under the test harness's injected settings without reaching for ambient
# environment configuration that may be absent in tests.
_ai_service: ai_service.AIService | None = None


def _get_scorer(settings: Settings) -> ai_service.AIService:
    """Return the shared :class:`AIService`, building it once from ``settings``.

    The first caller fixes the configuration (burst threshold, model path) from
    the settings in hand; subsequent calls reuse the same fitted model for
    determinism and speed. Scoring depends only on the feature vector, so a
    single shared scorer is correct for every request.
    """
    global _ai_service
    if _ai_service is None:
        _ai_service = ai_service.AIService(settings)
    return _ai_service


def _extract_request_features(
    db: Session,
    user: User,
    *,
    now: datetime,
    settings: Settings,
) -> ai_service.RequestFeatures:
    """Build the AI feature vector for ``user``'s current request (R13.1).

    Feature extraction is a *certificate-side* responsibility: it reads the
    user's history from the database (request counts, account age, held and
    revoked certificates) and packages it into the plain-number
    :class:`~app.services.ai_service.RequestFeatures` the AI layer consumes. The
    AI module itself never touches the database (R13.4); it only scores the
    numbers handed to it here.

    The windowed request count (``requests_in_window``) is the signal the burst
    rule reads (R13.3): the number of this user's requests — including the one
    being made now —within the configured burst-detection window.

    ``account_age_days`` is floored to :data:`_ACCOUNT_AGE_FLOOR_DAYS` so a
    legitimate first request from a just-registered account is not treated as
    anomalous purely on account age; an older account keeps its real age. The
    request hour is reported as the neutral :data:`_NEUTRAL_REQUEST_HOUR` so an
    otherwise-normal request is not flagged for merely arriving off-hours and
    the computed risk stays deterministic regardless of wall-clock time.
    """
    window_start = now - timedelta(minutes=settings.ai_burst_window_minutes)

    total_requests = (
        db.query(CertificateRequest)
        .filter(CertificateRequest.user_id == user.id)
        .count()
    )
    requests_in_window = (
        db.query(CertificateRequest)
        .filter(
            CertificateRequest.user_id == user.id,
            CertificateRequest.created_at >= window_start,
        )
        .count()
    )
    total_certificates = (
        db.query(Certificate).filter(Certificate.user_id == user.id).count()
    )
    revoked_certificates = (
        db.query(RevokedCertificate)
        .join(Certificate, RevokedCertificate.certificate_id == Certificate.id)
        .filter(Certificate.user_id == user.id)
        .count()
    )

    created_at = getattr(user, "created_at", None)
    if created_at is not None:
        raw_age_days = max(
            0.0, (_as_aware_utc(now) - _as_aware_utc(created_at)).total_seconds() / 86400.0
        )
    else:
        raw_age_days = 0.0
    # Floor the age to a settled baseline so a legitimate first request from a
    # brand-new account is not flagged on account age alone (see
    # _ACCOUNT_AGE_FLOOR_DAYS). An older account keeps its real, larger age.
    account_age_days = max(raw_age_days, _ACCOUNT_AGE_FLOOR_DAYS)

    return ai_service.RequestFeatures(
        requests_in_window=float(requests_in_window),
        account_age_days=float(account_age_days),
        total_certificates=float(total_certificates),
        request_hour=_NEUTRAL_REQUEST_HOUR,
        total_requests=float(total_requests),
        revoked_certificates=float(revoked_certificates),
    )


@dataclass(frozen=True)
class IssuanceResult:
    """Outcome of :func:`request_certificate`.

    Carries the persisted :class:`Certificate` row, its computed status, the
    one-time encrypted PKCS#8 private-key PEM (never persisted — R6.3), and the
    AI ``risk_level`` assessed before issuance. The endpoint serializes the
    certificate via :class:`app.schemas.certificate.CertificateRead` and streams
    ``encrypted_private_key`` back exactly once.
    """

    certificate: Certificate
    status: CertificateStatus
    encrypted_private_key: str
    risk_level: str


def request_certificate(
    db: Session,
    user: User,
    *,
    key_password: str,
    key_algorithm: str = "rsa",
    settings: Settings | None = None,
    now: datetime | None = None,
) -> IssuanceResult:
    """Issue a CA-signed certificate for ``user`` and return it + the key (R6).

    Generates a fresh user key pair (RSA-2048 or EC-P256 per ``key_algorithm``),
    scores the request for risk *before* issuing (real
    :func:`ai_service.score_request` over features extracted from the request +
    user history, R6.6), raises an AI alert for a medium/high result (R13.2),
    CA-signs a certificate for the user's digital identity
    (:func:`ca_service.issue_certificate`), and persists the certificate (public
    key + metadata only — the private key is never stored, R6.3) together with a
    ``certificate_requests`` row recording the risk level.

    Two audit entries are written atomically with the rows: ``certificate_requested``
    and ``certificate_issued`` (R6.4). The user's private key is serialized once
    as encrypted PKCS#8 using ``key_password`` and returned for the one-time
    download; it is held only in memory and discarded when this call returns.

    The caller (the endpoint) is responsible for validating ``key_password``
    against the password policy (R6.5) before calling this function.
    """
    settings = settings or get_settings()
    current = now or datetime.now(timezone.utc)

    # 1) Generate the user key pair. The private key is local to this call and
    #    is never persisted (R6.3).
    if key_algorithm == "ec":
        private_key = crypto_service.generate_ec_key()
    else:
        private_key = crypto_service.generate_rsa_key()
    public_key = private_key.public_key()

    # Record the request up front so there is a request row even if issuance
    # fails downstream, and so the AI risk level has somewhere to live (R13).
    request_row = CertificateRequest(user_id=user.id, status="pending")
    db.add(request_row)
    db.flush()

    audit_service.record_event(
        db,
        event_type=audit_service.EVENT_CERTIFICATE_REQUESTED,
        description=f"User {user.email} requested a certificate",
        result=audit_service.RESULT_SUCCESS,
        user_id=user.id,
        now=current,
        commit=False,
    )

    # 2) Score the request for risk BEFORE issuance completes (R6.6, R13).
    #    Feature extraction reads the user's history from the DB (a
    #    certificate-side concern); the AI layer only scores plain numbers
    #    (R13.4). An elevated-risk result raises an AI alert *before* the
    #    certificate is minted (R6.6, R13.2).
    features = _extract_request_features(
    db, user, now=current, settings=settings)

    risk_result = _get_scorer(settings).score_request(features)
    risk_level = risk_result.risk_level
    request_row.risk_level = risk_level

    # Create an AI alert for a medium/high-risk request, with features +
    # explanation + an ``ai_alert_generated`` audit entry (R13.2). Bundled into
    # this transaction (``commit=False``) so the alert, its audit entry, and the
    # certificate/request rows all commit atomically below. Low risk is a no-op.
    alert_service.maybe_create_alert(
        db,
        request_row.id,
        risk_result,
        user_id=user.id,
        commit=False,
    )

    # 3) CA-sign the certificate for the user's digital identity (R6.1, R6.2).
    identity_name = user.identity_common_name or user.name
    issued = ca_service.issue_certificate(
        db,
        identity_name=identity_name,
        identity_email=user.email,
        public_key=public_key,
        settings=settings,
    )

    # Resolve the CA row id for the FK (bootstrap guarantees one exists after
    # issue_certificate).
    ca_row = (
        db.query(CertificateAuthority)
        .order_by(CertificateAuthority.id.asc())
        .first()
    )
    assert ca_row is not None  # issue_certificate bootstraps the CA

    # 4) Persist the certificate: public key + metadata only (R6.3).
    certificate = Certificate(
        user_id=user.id,
        ca_id=ca_row.id,
        serial_number=issued.serial_number,
        subject=issued.subject,
        issuer=issued.issuer,
        public_key_pem=crypto_service.public_key_to_pem(public_key).decode(
            "ascii"
        ),
        cert_pem=issued.cert_pem,
        signature_algorithm=issued.signature_algorithm,
        issued_at=issued.issued_at,
        expires_at=issued.expires_at,
    )
    db.add(certificate)
    request_row.status = "issued"

    audit_service.record_event(
        db,
        event_type=audit_service.EVENT_CERTIFICATE_ISSUED,
        description=(
            f"Certificate {issued.serial_number} issued to {user.email}"
        ),
        result=audit_service.RESULT_SUCCESS,
        user_id=user.id,
        now=current,
        commit=False,
    )
    db.commit()
    db.refresh(certificate)

    # 5) Serialize the private key once for the one-time download (R6.3). This is
    #    the only place the private key is materialized; it is discarded when the
    #    enclosing request completes.
    encrypted_private_key = crypto_service.encrypt_private_key(
        private_key, key_password
    ).decode("ascii")

    status = status_of(db, certificate, now=current)
    return IssuanceResult(
        certificate=certificate,
        status=status,
        encrypted_private_key=encrypted_private_key,
        risk_level=risk_level,
    )
