"""Signing and verification endpoints (R11, R12).

This router is the HTTP face of :mod:`app.services.signing_service` and
:mod:`app.services.verification_service`. Both endpoints accept
``multipart/form-data`` uploads (PDF + supporting files) and are mounted under
``/api`` by :func:`app.main.create_app`, so the full paths are ``/api/sign`` and
``/api/verify``.

``POST /sign`` (R11)
--------------------
Multipart fields:

* ``document`` (file) — the PDF to sign; validated for type/size via
  :func:`app.core.uploads.validate_upload` (R11.6).
* ``encrypted_private_key`` (file) — the user's encrypted PKCS#8 private-key PEM.
* ``key_password`` (form) — the password that decrypts the key (R11.2).
* ``certificate_id`` (form, optional) — id of one of the caller's own
  certificates to sign with; or
* ``certificate_pem`` (form, optional) — an inline signer certificate PEM.

Exactly one of ``certificate_id`` / ``certificate_pem`` must be supplied. On a
key-decrypt failure the endpoint returns 400 with code ``key_decrypt_failed``
and produces no signature (R11.2); on a key↔certificate mismatch it returns 400
with code ``key_cert_mismatch`` (R11.3). On success it persists a
``digital_signatures`` row (document digest + metadata only, never the private
key — R11.5), writes a ``document_signed`` audit entry, and returns the three
download artifacts (original PDF, detached ``.sig`` envelope, signer
certificate) bundled as a ``application/zip`` archive (R11.4).

``POST /verify`` (R12)
----------------------
Multipart fields: ``document`` (PDF, validated), ``signature`` (the ``.sig``
envelope), ``certificate`` (signer certificate PEM). Runs the full verification
and always returns HTTP 200 with the structured result (R12.9, R12.10): the
computed digest, algorithm, holder/issuer/serial, validation instant, per-check
map, overall Spanish label, and the trust-independent ``signature_valid``
boolean. A ``verification_records`` row is persisted and a ``document_verified``
audit entry is written.
"""

from __future__ import annotations

import io
import json
import zipfile

from fastapi import APIRouter, Depends, File, Form, HTTPException, UploadFile, status
from fastapi.responses import Response
from sqlalchemy.orm import Session

from app.core.config import Settings, get_settings
from app.core.database import get_db
from app.core.deps import get_current_user
from app.core.uploads import validate_upload
from app.models.certificate import Certificate
from app.models.digital_signature import DigitalSignature
from app.models.user import User
from app.models.verification_record import VerificationRecord
from app.schemas.signing import VerificationResultResponse
from app.services import (
    audit_service,
    certificate_service,
    signing_service,
    verification_service,
)
from app.services.signing_service import SigningError

router = APIRouter(tags=["signing"])

_ZIP_MEDIA_TYPE = "application/zip"

# Map a SigningError code to the 400 contract. Both abort conditions produce no
# signature and no persisted state (R11.2, R11.3).
_SIGNING_ERROR_STATUS = status.HTTP_400_BAD_REQUEST


def _resolve_certificate_pem(
    db: Session,
    current_user: User,
    *,
    certificate_id: int | None,
    certificate_pem: str | None,
) -> str:
    """Resolve the signer certificate PEM from an id or an inline PEM.

    Exactly one of ``certificate_id`` / ``certificate_pem`` must be supplied. A
    ``certificate_id`` is resolved through the ownership-scoped
    :func:`certificate_service.get_certificate`, so a caller can only sign with a
    certificate they own (or, for an admin, any) — an unknown or inaccessible id
    is reported as 404, matching the certificate-detail endpoint's isolation
    stance. Supplying neither or both is a 422 request error.
    """
    has_id = certificate_id is not None
    has_pem = bool(certificate_pem and certificate_pem.strip())
    if has_id == has_pem:
        raise HTTPException(
            status_code=422,
            detail={
                "code": "certificate_selection",
                "message": (
                    "Provide exactly one of 'certificate_id' or "
                    "'certificate_pem'"
                ),
            },
        )
    if has_pem:
        return certificate_pem  # type: ignore[return-value]
    certificate = certificate_service.get_certificate(
        db, current_user, int(certificate_id)  # type: ignore[arg-type]
    )
    if certificate is None:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail="Certificate not found",
        )
    return certificate.cert_pem


def _certificate_by_serial(
    db: Session, serial_number: str
) -> Certificate | None:
    """Return the persisted certificate for a serial, if one exists."""
    return (
        db.query(Certificate)
        .filter(Certificate.serial_number == serial_number)
        .first()
    )


@router.post("/sign")
async def sign_document(
    document: UploadFile = File(...),
    encrypted_private_key: UploadFile = File(...),
    key_password: str = Form(...),
    certificate_id: int | None = Form(default=None),
    certificate_pem: str | None = Form(default=None),
    db: Session = Depends(get_db),
    current_user: User = Depends(get_current_user),
    settings: Settings = Depends(get_settings),
) -> Response:
    """Produce a detached signature for an uploaded PDF (R11).

    Validates the upload (R11.6), resolves the signer certificate, and calls
    :func:`signing_service.sign_document`. A key-decrypt failure (R11.2) or a
    key↔certificate mismatch (R11.3) aborts with 400 and a specific code before
    any state is persisted. On success the ``digital_signatures`` metadata row
    is written (no private key — R11.5), a ``document_signed`` audit entry is
    recorded, and the original PDF + ``.sig`` + certificate are returned as a
    single ZIP archive (R11.4).
    """
    pdf_bytes = await document.read()
    validate_upload(pdf_bytes, document.content_type, settings=settings)
    enc_key_bytes = await encrypted_private_key.read()

    signer_pem = _resolve_certificate_pem(
        db,
        current_user,
        certificate_id=certificate_id,
        certificate_pem=certificate_pem,
    )

    try:
        result = signing_service.sign_document(
            pdf_bytes, enc_key_bytes, key_password, signer_pem
        )
    except SigningError as exc:
        # R11.2 / R11.3: abort with a specific code, produce no signature, and
        # persist nothing. Record the failed attempt in the audit trail.
        audit_service.record_event(
            db,
            event_type=audit_service.EVENT_DOCUMENT_SIGNED,
            description=f"Signing aborted ({exc.code})",
            result=audit_service.RESULT_FAILURE,
            user_id=current_user.id,
        )
        raise HTTPException(
            status_code=_SIGNING_ERROR_STATUS,
            detail={"code": exc.code, "message": str(exc)},
        ) from exc

    # Persist signature metadata (no private key — R11.5). Link to a persisted
    # certificate row when the serial is known; an inline PEM for a certificate
    # not stored locally is still signed but has no certificate_id to reference.
    certificate = _certificate_by_serial(
        db, result.envelope.certificate_serial
    )
    if certificate is not None:
        signature = DigitalSignature(
            user_id=current_user.id,
            certificate_id=certificate.id,
            document_sha256=result.document_sha256,
            algorithm=result.algorithm,
        )
        db.add(signature)
    audit_service.record_event(
        db,
        event_type=audit_service.EVENT_DOCUMENT_SIGNED,
        description=(
            f"Document signed ({result.algorithm}, "
            f"sha256={result.document_sha256})"
        ),
        result=audit_service.RESULT_SUCCESS,
        user_id=current_user.id,
        commit=False,
    )
    db.commit()

    archive = _build_sign_archive(result)
    return Response(
        content=archive,
        media_type=_ZIP_MEDIA_TYPE,
        headers={
            "Content-Disposition": 'attachment; filename="signed-document.zip"',
            "X-Document-SHA256": result.document_sha256,
            "X-Signature-Algorithm": result.algorithm,
        },
    )


def _build_sign_archive(result: signing_service.SignResult) -> bytes:
    """Bundle the three signing artifacts into a ZIP archive (R11.4).

    The archive carries the original PDF unchanged (``document.pdf``), the
    detached signature envelope (``signature.sig``), and the signer certificate
    (``certificate.pem``) so the detached-signature triple travels together as a
    single download. The signature is never embedded in the PDF.
    """
    buffer = io.BytesIO()
    with zipfile.ZipFile(buffer, "w", zipfile.ZIP_DEFLATED) as zf:
        zf.writestr("document.pdf", result.pdf_bytes)
        zf.writestr("signature.sig", result.sig_bytes)
        zf.writestr("certificate.pem", result.certificate_pem)
    return buffer.getvalue()


@router.post("/verify", response_model=VerificationResultResponse)
async def verify_document(
    document: UploadFile = File(...),
    signature: UploadFile = File(...),
    certificate: UploadFile = File(...),
    db: Session = Depends(get_db),
    current_user: User = Depends(get_current_user),
    settings: Settings = Depends(get_settings),
) -> VerificationResultResponse:
    """Verify a detached PDF signature and return the full result (R12).

    Validates the PDF upload (R11.6/R18.2), runs
    :func:`verification_service.verify_document` over the uploaded ``.sig`` and
    signer certificate, persists a ``verification_records`` row (overall label +
    per-check map as JSON, R12.10), writes a ``document_verified`` audit entry,
    and returns HTTP 200 with the structured result. A verification that reports
    a negative outcome (tampered, invalid signature, untrusted, revoked, expired)
    is still a successful request: the outcome lives in the body, never an error
    status (R12.9, R12.10).
    """
    pdf_bytes = await document.read()
    validate_upload(pdf_bytes, document.content_type, settings=settings)
    sig_bytes = await signature.read()
    cert_bytes = await certificate.read()

    try:
        result = verification_service.verify_document(
            db, pdf_bytes, sig_bytes, cert_bytes, settings=settings
        )
    except SigningError as exc:
        # A malformed .sig envelope is a client error, not a verification
        # outcome: report it as 422 rather than fabricating a result.
        raise HTTPException(
            status_code=422,
            detail={"code": exc.code, "message": str(exc)},
        ) from exc

    record = VerificationRecord(
        user_id=current_user.id,
        certificate_serial=result.certificate_serial,
        document_sha256=result.computed_sha256,
        result_label=result.overall_label,
        checks_json=json.dumps(result.checks),
    )
    db.add(record)
    audit_service.record_event(
        db,
        event_type=audit_service.EVENT_DOCUMENT_VERIFIED,
        description=(
            f"Document verified: {result.overall_label} "
            f"(signature_valid={result.signature_valid})"
        ),
        result=audit_service.RESULT_SUCCESS,
        user_id=current_user.id,
        commit=False,
    )
    db.commit()

    return VerificationResultResponse.from_result(result)
