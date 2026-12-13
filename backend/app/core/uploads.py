"""Upload validation utility (R11.6, R18.2).

Both document-signing (tasks 21/23) and signature-verification (tasks 22/23)
accept a PDF upload. R18.2 requires *every* file upload to enforce the
configured maximum size and allowed content type, and R11.6 requires a
non-conforming upload to be rejected with the restriction reported. This module
is the single place that decides "is this upload acceptable?", so both flows
share one definition and the rule is tested once (Property 19).

Acceptance rule (documented, and what Property 19 recomputes)
-------------------------------------------------------------
An upload is accepted **iff all** of the following hold:

1. **Declared content type is allowed.** ``content_type`` (case-insensitively,
   ignoring any ``; charset=...`` parameter) is one of
   ``settings.allowed_content_types`` — ``application/pdf`` by default.
2. **Content is actually a PDF.** The raw bytes begin with the ``%PDF-`` magic
   marker. This defends against a non-PDF payload mislabelled as
   ``application/pdf``; a client cannot bypass the type check merely by setting
   a header. A real PDF always starts with ``%PDF-`` per the PDF specification.
3. **Size is within the limit.** ``1 <= len(content) <= settings.max_upload_bytes``.
   Zero-byte uploads are rejected: an empty file cannot carry the ``%PDF-``
   marker and is never a meaningful document to sign or verify.

Any upload failing one or more clauses is rejected. The predicate
:func:`is_valid_upload` is pure and total (it returns a ``bool`` for every
input and never raises), which lets Property 19 exercise it exhaustively without
FastAPI or a database. :func:`validate_upload` is the FastAPI-facing wrapper that
turns a rejection into the uniform ``HTTP 422`` contract used elsewhere
(see :mod:`app.core.errors`), reporting which restriction was violated (R11.6).
"""

from __future__ import annotations

from collections.abc import Iterable, Sequence

from fastapi import HTTPException

from app.core.config import Settings, get_settings

# The PDF magic marker. Every conforming PDF file begins with these bytes
# ("%PDF-" followed by a version such as 1.7). We match the prefix only; the
# version digits are not relevant to the acceptance decision.
PDF_MAGIC: bytes = b"%PDF-"

# 422 spelled as the stable literal, matching app.core.errors and the routers:
# the Starlette constant name churned ("UNPROCESSABLE_ENTITY" ->
# "UNPROCESSABLE_CONTENT") but the numeric code is fixed.
_HTTP_422_UNPROCESSABLE = 422


def _normalize_content_type(content_type: str | None) -> str:
    """Return the bare media type: lower-cased, trimmed, parameters dropped.

    HTTP ``Content-Type`` may carry parameters (e.g.
    ``application/pdf; charset=binary``); only the media type before the first
    ``;`` participates in the allow-list decision. ``None`` (a missing header)
    normalises to the empty string, which matches no allowed type.
    """
    if not content_type:
        return ""
    return content_type.split(";", 1)[0].strip().lower()


def _allowed_set(allowed_content_types: Iterable[str]) -> frozenset[str]:
    """Normalise the configured allow-list for case-insensitive membership."""
    return frozenset(_normalize_content_type(item) for item in allowed_content_types)


def has_pdf_magic(content: bytes) -> bool:
    """Return ``True`` iff ``content`` begins with the ``%PDF-`` marker."""
    return content.startswith(PDF_MAGIC)


def is_valid_upload(
    content: bytes,
    content_type: str | None,
    *,
    max_bytes: int,
    allowed_content_types: Sequence[str],
) -> bool:
    """Pure, total acceptance predicate for an upload (Property 19).

    Returns ``True`` iff the declared content type is allowed, the bytes carry
    the PDF magic marker, and ``1 <= len(content) <= max_bytes``. Never raises:
    every ``(content, content_type)`` maps to a boolean, so the property test can
    recompute the expected result independently from the same inputs.
    """
    size = len(content)
    size_ok = 1 <= size <= max_bytes
    type_ok = _normalize_content_type(content_type) in _allowed_set(allowed_content_types)
    magic_ok = has_pdf_magic(content)
    return size_ok and type_ok and magic_ok


class UploadValidationError(Exception):
    """Raised when an upload violates the configured restrictions (R11.6).

    ``reasons`` lists the specific restriction(s) violated so callers can report
    exactly what was wrong (e.g. ``["not a PDF", "exceeds size limit"]``).
    """

    def __init__(self, reasons: Sequence[str]) -> None:
        self.reasons = list(reasons)
        super().__init__("; ".join(self.reasons) or "invalid upload")


def _rejection_reasons(
    content: bytes,
    content_type: str | None,
    *,
    max_bytes: int,
    allowed_content_types: Sequence[str],
) -> list[str]:
    """List the restriction(s) a rejected upload violates (empty if accepted)."""
    reasons: list[str] = []
    size = len(content)
    if size == 0:
        reasons.append("file is empty")
    elif size > max_bytes:
        reasons.append(f"file exceeds the maximum size of {max_bytes} bytes")
    if _normalize_content_type(content_type) not in _allowed_set(allowed_content_types):
        allowed = ", ".join(allowed_content_types)
        reasons.append(f"content type must be one of: {allowed}")
    if size > 0 and not has_pdf_magic(content):
        reasons.append("file content is not a valid PDF")
    return reasons


def validate_upload(
    content: bytes,
    content_type: str | None,
    *,
    settings: Settings | None = None,
) -> None:
    """Validate an upload, raising ``HTTP 422`` on rejection (R11.6, R18.2).

    Reads the configured ``max_upload_bytes`` and ``allowed_content_types`` from
    ``settings`` (defaulting to the process settings). On success returns
    ``None``; on failure raises :class:`fastapi.HTTPException` with status 422 and
    a field-detail payload listing the violated restriction(s), matching the
    uniform validation contract in :mod:`app.core.errors`.
    """
    cfg = settings or get_settings()
    if is_valid_upload(
        content,
        content_type,
        max_bytes=cfg.max_upload_bytes,
        allowed_content_types=cfg.allowed_content_types,
    ):
        return
    reasons = _rejection_reasons(
        content,
        content_type,
        max_bytes=cfg.max_upload_bytes,
        allowed_content_types=cfg.allowed_content_types,
    )
    raise HTTPException(
        status_code=_HTTP_422_UNPROCESSABLE,
        detail={
            "code": "upload_rejected",
            "message": "Uploaded file does not meet the upload restrictions",
            "reasons": reasons,
        },
    )
