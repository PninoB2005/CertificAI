"""Property and unit tests for the upload validation predicate (Property 19).

Property 19 — Upload validation predicate
(**Validates: Requirements 11.6, 18.2**): for every uploaded file, acceptance
holds iff the content is a PDF *and* its size is within the limit; every other
input is rejected.

The implementation's documented acceptance rule (see
:mod:`app.core.uploads`) is: an upload is accepted iff

1. the declared content type is in the allowed list (case-insensitive, with any
   ``; charset=...`` parameter dropped), **and**
2. the raw bytes begin with the ``%PDF-`` magic marker (so a non-PDF payload
   mislabelled as ``application/pdf`` is rejected), **and**
3. ``1 <= len(content) <= max_bytes`` (empty uploads rejected).

The property below generates arbitrary ``(content, content_type)`` pairs across
the whole input space — real PDFs, random bytes, PDFs that are too large, empty
files, correct and bogus content types, mixed case, parameterised headers, and
``None`` — and asserts ``is_valid_upload(...)`` equals an **independently
recomputed** oracle built from the same raw inputs. The oracle deliberately does
not call into the implementation module; it re-derives the three clauses from
first principles so the test cannot be satisfied by a buggy predicate that the
oracle also shares.

The FastAPI-facing :func:`app.core.uploads.validate_upload` is checked for
consistency with the predicate (accept ⇒ returns, reject ⇒ 422 with reasons) in
the unit tests at the bottom.
"""

from __future__ import annotations

from collections.abc import Sequence

import pytest
from fastapi import HTTPException
from hypothesis import given, settings
from hypothesis import strategies as st

from app.core.uploads import (
    PDF_MAGIC,
    is_valid_upload,
    validate_upload,
)

# >=100 examples per the project's testing strategy (design "Testing Strategy").
_PBT = settings(max_examples=300, deadline=None)

# A small, fixed configuration mirroring the Settings defaults but tiny enough
# that the size boundary is exercised cheaply by generated inputs.
_MAX_BYTES = 1024
_ALLOWED = ["application/pdf"]


# --- Independent oracle -------------------------------------------------------


def _oracle_accepts(
    content: bytes,
    content_type: str | None,
    *,
    max_bytes: int,
    allowed_content_types: Sequence[str],
) -> bool:
    """Recompute the expected acceptance from raw inputs, implementation-free.

    This mirrors the *specification* (Property 19 + the documented rule), not the
    implementation: a file is a PDF iff its declared type is allowed and its
    bytes start with ``%PDF-``; it is within the limit iff its length is in
    ``[1, max_bytes]``. Written independently so a shared bug cannot hide.
    """
    # Clause 1: declared content type allowed (case-insensitive, no parameters).
    if content_type is None:
        bare_type = ""
    else:
        bare_type = content_type.split(";", 1)[0].strip().lower()
    allowed_norm = {t.split(";", 1)[0].strip().lower() for t in allowed_content_types}
    type_ok = bare_type in allowed_norm

    # Clause 2: actual PDF content (magic marker).
    magic_ok = content[: len(PDF_MAGIC)] == PDF_MAGIC

    # Clause 3: size within [1, max_bytes].
    size_ok = 1 <= len(content) <= max_bytes

    return type_ok and magic_ok and size_ok


# --- Generators ---------------------------------------------------------------

# Content types spanning allowed (exact + mixed case + with parameters) and a
# variety of disallowed values, so the type clause is pulled both ways.
_content_types = st.one_of(
    st.just("application/pdf"),
    st.just("APPLICATION/PDF"),
    st.just("Application/Pdf"),
    st.just("application/pdf; charset=binary"),
    st.just("  application/pdf  "),
    st.just("text/plain"),
    st.just("image/png"),
    st.just("application/octet-stream"),
    st.just("application/x-pdf"),
    st.just(""),
    st.none(),
    st.text(max_size=40),
)

# Raw bytes: a real-ish PDF (magic prefix + arbitrary tail), arbitrary bytes
# (usually missing the magic), explicit empty bytes, and oversized PDFs that
# straddle the size boundary. Sizes range from 0 to just over _MAX_BYTES.
_pdf_like = st.builds(
    lambda tail: PDF_MAGIC + tail,
    st.binary(min_size=0, max_size=_MAX_BYTES + 64),
)
_arbitrary = st.binary(min_size=0, max_size=_MAX_BYTES + 64)
_empty = st.just(b"")
# Deliberately straddle the limit: lengths from max-2 to max+8.
_boundary_pdf = st.integers(min_value=_MAX_BYTES - 2, max_value=_MAX_BYTES + 8).map(
    lambda n: PDF_MAGIC + b"\x00" * max(0, n - len(PDF_MAGIC))
)

_contents = st.one_of(_pdf_like, _arbitrary, _empty, _boundary_pdf)


# --- Property 19 --------------------------------------------------------------


@_PBT
@given(content=_contents, content_type=_content_types)
def test_acceptance_matches_oracle(content: bytes, content_type: str | None) -> None:
    """``is_valid_upload`` equals the independent oracle for every input.

    This is the full biconditional of Property 19: accept iff PDF-and-within-
    limit, reject in every other case. Because the oracle is recomputed from the
    raw ``(content, content_type)`` without touching the implementation, equality
    across the generated space pins the predicate to the specification.

    **Validates: Requirements 11.6, 18.2**
    """
    expected = _oracle_accepts(
        content,
        content_type,
        max_bytes=_MAX_BYTES,
        allowed_content_types=_ALLOWED,
    )
    actual = is_valid_upload(
        content,
        content_type,
        max_bytes=_MAX_BYTES,
        allowed_content_types=_ALLOWED,
    )
    assert actual is expected, (
        f"len={len(content)} type={content_type!r} "
        f"magic={content[: len(PDF_MAGIC)]!r} expected={expected} actual={actual}"
    )


@_PBT
@given(content=_contents, content_type=_content_types)
def test_predicate_is_total_boolean(content: bytes, content_type: str | None) -> None:
    """The predicate returns a bool for every input and never raises (totality).

    **Validates: Requirements 11.6, 18.2**
    """
    result = is_valid_upload(
        content,
        content_type,
        max_bytes=_MAX_BYTES,
        allowed_content_types=_ALLOWED,
    )
    assert isinstance(result, bool)


@_PBT
@given(tail=st.binary(min_size=0, max_size=_MAX_BYTES - len(PDF_MAGIC)))
def test_valid_pdf_within_limit_is_accepted(tail: bytes) -> None:
    """Any ``%PDF-`` document within the size limit and correct type is accepted.

    Guards against a vacuous predicate that rejects everything (which would
    trivially satisfy "all other inputs rejected"). A genuine, in-bounds PDF must
    be accepted.

    **Validates: Requirements 11.6, 18.2**
    """
    content = PDF_MAGIC + tail
    assert is_valid_upload(
        content,
        "application/pdf",
        max_bytes=_MAX_BYTES,
        allowed_content_types=_ALLOWED,
    ) is True


# --- Unit tests: concrete representative cases --------------------------------


def _valid_pdf() -> bytes:
    return PDF_MAGIC + b"1.7\n%fake pdf body\n"


def test_valid_pdf_accepted_example() -> None:
    assert is_valid_upload(
        _valid_pdf(),
        "application/pdf",
        max_bytes=_MAX_BYTES,
        allowed_content_types=_ALLOWED,
    )


def test_non_pdf_content_with_pdf_type_rejected() -> None:
    """A payload labelled PDF but lacking the magic bytes is rejected (R11.6)."""
    assert not is_valid_upload(
        b"this is plain text, not a pdf",
        "application/pdf",
        max_bytes=_MAX_BYTES,
        allowed_content_types=_ALLOWED,
    )


def test_pdf_bytes_with_wrong_type_rejected() -> None:
    """Real PDF bytes sent with a disallowed content type are rejected (R18.2)."""
    assert not is_valid_upload(
        _valid_pdf(),
        "text/plain",
        max_bytes=_MAX_BYTES,
        allowed_content_types=_ALLOWED,
    )


def test_oversized_pdf_rejected() -> None:
    """A PDF larger than the limit is rejected (R18.2)."""
    oversized = PDF_MAGIC + b"\x00" * (_MAX_BYTES + 1)
    assert not is_valid_upload(
        oversized,
        "application/pdf",
        max_bytes=_MAX_BYTES,
        allowed_content_types=_ALLOWED,
    )


def test_empty_upload_rejected() -> None:
    assert not is_valid_upload(
        b"",
        "application/pdf",
        max_bytes=_MAX_BYTES,
        allowed_content_types=_ALLOWED,
    )


def test_exact_limit_pdf_accepted() -> None:
    """A PDF whose size exactly equals the limit is accepted (boundary)."""
    content = PDF_MAGIC + b"\x00" * (_MAX_BYTES - len(PDF_MAGIC))
    assert len(content) == _MAX_BYTES
    assert is_valid_upload(
        content,
        "application/pdf",
        max_bytes=_MAX_BYTES,
        allowed_content_types=_ALLOWED,
    )


def test_content_type_case_and_parameter_insensitive() -> None:
    assert is_valid_upload(
        _valid_pdf(),
        "APPLICATION/PDF; charset=binary",
        max_bytes=_MAX_BYTES,
        allowed_content_types=_ALLOWED,
    )


def test_none_content_type_rejected() -> None:
    assert not is_valid_upload(
        _valid_pdf(),
        None,
        max_bytes=_MAX_BYTES,
        allowed_content_types=_ALLOWED,
    )


# --- FastAPI-facing validator consistency -------------------------------------


class _Cfg:
    """Minimal stand-in for Settings carrying only the fields used here."""

    def __init__(self, max_upload_bytes: int, allowed_content_types: list[str]) -> None:
        self.max_upload_bytes = max_upload_bytes
        self.allowed_content_types = allowed_content_types


def test_validate_upload_accepts_valid_pdf() -> None:
    """A valid upload passes ``validate_upload`` without raising."""
    cfg = _Cfg(_MAX_BYTES, _ALLOWED)
    # Should not raise.
    validate_upload(_valid_pdf(), "application/pdf", settings=cfg)  # type: ignore[arg-type]


def test_validate_upload_rejects_with_422_and_reasons() -> None:
    """A rejected upload raises 422 and reports the violated restriction (R11.6)."""
    cfg = _Cfg(_MAX_BYTES, _ALLOWED)
    with pytest.raises(HTTPException) as exc_info:
        validate_upload(b"not a pdf", "text/plain", settings=cfg)  # type: ignore[arg-type]
    exc = exc_info.value
    assert exc.status_code == 422
    assert isinstance(exc.detail, dict)
    assert exc.detail["code"] == "upload_rejected"
    assert exc.detail["reasons"], "reasons should list what was violated"


@_PBT
@given(content=_contents, content_type=_content_types)
def test_validate_upload_consistent_with_predicate(
    content: bytes, content_type: str | None
) -> None:
    """``validate_upload`` raises iff ``is_valid_upload`` is False (same decision).

    Ties the HTTP wrapper to the pure predicate so the two can never disagree.

    **Validates: Requirements 11.6, 18.2**
    """
    cfg = _Cfg(_MAX_BYTES, _ALLOWED)
    accepted = is_valid_upload(
        content,
        content_type,
        max_bytes=_MAX_BYTES,
        allowed_content_types=_ALLOWED,
    )
    if accepted:
        validate_upload(content, content_type, settings=cfg)  # type: ignore[arg-type]
    else:
        with pytest.raises(HTTPException) as exc_info:
            validate_upload(content, content_type, settings=cfg)  # type: ignore[arg-type]
        assert exc_info.value.status_code == 422
