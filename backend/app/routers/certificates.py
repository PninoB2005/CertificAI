"""Certificate lifecycle and CA endpoints (R5.3, R6–R10).

This router is the HTTP face of :mod:`app.services.certificate_service` and
:mod:`app.services.ca_service`. It stays thin: it authenticates/authorizes via
the shared dependencies (:func:`get_current_user`, ownership scoping in the
service), validates request bodies through the strict request schemas (R18.1),
and maps service outcomes/exceptions to the HTTP contract.

Endpoints (all mounted under ``/api`` by :func:`app.main.create_app`):

* ``POST /certificates/request`` — issue a CA-signed certificate; validate the
  key-protection password against the policy (R6.5); return the public metadata
  plus the one-time encrypted PKCS#8 private key (R6.3). Audits
  ``certificate_requested`` + ``certificate_issued`` (R6.4).
* ``GET /certificates`` — ownership-scoped list; admins see all (R7.1, R7.4).
* ``GET /certificates/history`` — the caller's certificate history (R9.1).
* ``GET /certificates/{id}`` — detail for an owned certificate or any (admin)
  (R7.2).
* ``GET /certificates/{id}/download`` — PEM/CRT download, no private key (R8.1).
* ``POST /certificates/{id}/revoke`` — revoke (owner/admin), idempotent repeat
  rejected as already-revoked; audits ``certificate_revoked`` (R10).
* ``GET /ca/root.pem`` — public root CA certificate (R5.3).
* ``GET /crl.pem`` — public X.509 CRL (R10).

Route ordering note: ``/certificates/history`` is declared before
``/certificates/{certificate_id}`` so the literal path is matched first and
``history`` is never parsed as an ``{id}``.
"""

from __future__ import annotations

from fastapi import APIRouter, Depends, HTTPException, Query, status
from fastapi.responses import Response
from sqlalchemy.orm import Session

from app.core.config import Settings, get_settings
from app.core.database import get_db
from app.core.deps import get_current_user
from app.core.security import password_violations
from app.models.user import User
from app.schemas.certificate import (
    CertificateIssueResponse,
    CertificateListResponse,
    CertificateRead,
    CertificateRequestCreate,
)
from app.services import certificate_service
from app.services.certificate_service import RevocationError

router = APIRouter(tags=["certificates"])

# PEM media type for certificate and CRL downloads. ``application/x-pem-file`` is
# the conventional type for PEM-wrapped material; a filename is suggested via
# Content-Disposition so a browser saves a sensible artifact.
_PEM_MEDIA_TYPE = "application/x-pem-file"

# 422 as a stable literal, matching app.core.errors: the Starlette constant name
# changed ("UNPROCESSABLE_ENTITY" -> "UNPROCESSABLE_CONTENT") but the code is fixed.
_HTTP_422_UNPROCESSABLE = 422


# --- Public CA endpoints (R5.3, R10) -----------------------------------------


@router.get("/ca/root.pem")
def get_root_certificate(
    db: Session = Depends(get_db),
    settings: Settings = Depends(get_settings),
) -> Response:
    """Return the root CA certificate in PEM (R5.3). Public, no auth."""
    pem = certificate_service.ca_service.root_certificate_pem(db, settings)
    return Response(
        content=pem.encode("ascii"),
        media_type=_PEM_MEDIA_TYPE,
        headers={"Content-Disposition": 'attachment; filename="root.pem"'},
    )


@router.get("/crl.pem")
def get_crl(
    db: Session = Depends(get_db),
    settings: Settings = Depends(get_settings),
) -> Response:
    """Return the current X.509 CRL in PEM (R10). Public, no auth."""
    pem = certificate_service.build_crl(db, settings)
    return Response(
        content=pem,
        media_type=_PEM_MEDIA_TYPE,
        headers={"Content-Disposition": 'attachment; filename="crl.pem"'},
    )


# --- Certificate request (R6) ------------------------------------------------


@router.post(
    "/certificates/request",
    response_model=CertificateIssueResponse,
    status_code=status.HTTP_201_CREATED,
)
def request_certificate(
    payload: CertificateRequestCreate,
    db: Session = Depends(get_db),
    current_user: User = Depends(get_current_user),
    settings: Settings = Depends(get_settings),
) -> CertificateIssueResponse:
    """Issue a CA-signed certificate and return the one-time key (R6).

    The key-protection password is validated against the password policy (R6.5)
    before any key is generated; a weak password is reported as a 422 policy
    violation, mirroring registration. On success the certificate is issued and
    persisted (public material only — R6.3), ``certificate_requested`` and
    ``certificate_issued`` audit entries are written (R6.4), and the encrypted
    PKCS#8 private key is returned exactly once for the user to download.
    """
    violations = password_violations(payload.key_password)
    if violations:
        # 422 spelled as the stable literal rather than the framework constant
        # whose name has churned across Starlette versions (see app.core.errors).
        raise HTTPException(
            status_code=_HTTP_422_UNPROCESSABLE,
            detail={
                "message": "Key-protection password does not meet the policy",
                "violations": list(violations),
            },
        )

    result = certificate_service.request_certificate(
        db,
        current_user,
        key_password=payload.key_password,
        key_algorithm=payload.key_algorithm,
        settings=settings,
    )
    return CertificateIssueResponse(
        certificate=CertificateRead.from_certificate(
            result.certificate, result.status
        ),
        encrypted_private_key=result.encrypted_private_key,
        risk_level=result.risk_level,
    )


# --- Listing / history / detail / download (R7, R8, R9) ----------------------


@router.get("/certificates", response_model=CertificateListResponse)
def list_certificates(
    db: Session = Depends(get_db),
    current_user: User = Depends(get_current_user),
) -> CertificateListResponse:
    """List certificates visible to the caller; admins see all (R7.1, R7.4)."""
    rows = certificate_service.list_certificates(db, current_user)
    views = [
        CertificateRead.from_certificate(
            row, certificate_service.status_of(db, row)
        )
        for row in rows
    ]
    return CertificateListResponse(certificates=views)


@router.get("/certificates/history")
def certificate_history(
    db: Session = Depends(get_db),
    current_user: User = Depends(get_current_user),
) -> list[dict]:
    """Return the caller's certificate history, reverse-chronological (R9.1)."""
    events = certificate_service.history(db, current_user)
    return [
        {
            "event_type": e.event_type,
            "timestamp": e.timestamp.isoformat(),
            "description": e.description,
            "serial_number": e.serial_number,
        }
        for e in events
    ]


@router.get("/certificates/{certificate_id}", response_model=CertificateRead)
def get_certificate(
    certificate_id: int,
    db: Session = Depends(get_db),
    current_user: User = Depends(get_current_user),
) -> CertificateRead:
    """Return one certificate the caller may access (owner/admin) (R7.2).

    Returns 404 for both a missing certificate and one owned by another user,
    so the endpoint does not leak the existence of other users' certificates.
    """
    certificate = certificate_service.get_certificate(
        db, current_user, certificate_id
    )
    if certificate is None:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND, detail="Certificate not found"
        )
    return CertificateRead.from_certificate(
        certificate, certificate_service.status_of(db, certificate)
    )


@router.get("/certificates/{certificate_id}/download")
def download_certificate(
    certificate_id: int,
    db: Session = Depends(get_db),
    current_user: User = Depends(get_current_user),
) -> Response:
    """Download a certificate as PEM/CRT; never includes a private key (R8.1)."""
    certificate = certificate_service.get_certificate(
        db, current_user, certificate_id
    )
    if certificate is None:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND, detail="Certificate not found"
        )
    pem = certificate_service.export_certificate(certificate)
    filename = f"certificate-{certificate.serial_number}.pem"
    return Response(
        content=pem,
        media_type=_PEM_MEDIA_TYPE,
        headers={"Content-Disposition": f'attachment; filename="{filename}"'},
    )


# --- Revocation (R10) --------------------------------------------------------


@router.post("/certificates/{certificate_id}/revoke")
def revoke_certificate(
    certificate_id: int,
    db: Session = Depends(get_db),
    current_user: User = Depends(get_current_user),
    reason: str | None = Query(default=None, max_length=255),
) -> dict:
    """Revoke a certificate (owner/admin); audit it (R10.1–R10.3).

    A first revocation adds the serial to the CRL and returns the revocation
    timestamp. A repeat revocation of an already-revoked certificate is rejected
    with 409 (double-revoke rejection, R10.5) rather than silently succeeding,
    while the service still records the attempt in the audit trail. Revoking a
    certificate the caller may not access is reported as 404, matching the
    detail endpoint's ownership-isolation stance.
    """
    try:
        result = certificate_service.revoke_certificate(
            db, current_user, certificate_id, reason=reason
        )
    except RevocationError as exc:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND, detail="Certificate not found"
        ) from exc

    if not result.newly_revoked:
        raise HTTPException(
            status_code=status.HTTP_409_CONFLICT,
            detail="Certificate is already revoked",
        )

    return {
        "serial_number": result.serial_number,
        "revoked": True,
        "revoked_at": result.revoked_at.isoformat(),
    }
