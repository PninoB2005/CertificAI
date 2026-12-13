"""Request/response schemas for signing and verification (R11, R12).

These models describe the JSON *response* surface of the signing and
verification endpoints. The inbound side of both endpoints is ``multipart/
form-data`` (file uploads plus form fields), which FastAPI expresses with
``UploadFile`` / ``Form`` parameters in the router rather than a Pydantic body
model, so there is no request body schema here.

Multipart contract (documented for the frontend, task 24)
---------------------------------------------------------
``POST /sign`` — ``multipart/form-data`` with:

* ``document`` (file, required) — the PDF to sign. Validated for content type
  and size via :func:`app.core.uploads.validate_upload` (R11.6).
* ``encrypted_private_key`` (file, required) — the user's encrypted PKCS#8
  private-key PEM (the one-time download from certificate issuance).
* ``key_password`` (form field, required) — the password that decrypts the
  private key (R11.2).
* ``certificate_id`` (form field, optional) — the id of one of the caller's
  own certificates to sign with; the server reads its stored PEM.
* ``certificate_pem`` (form field, optional) — an inline signer-certificate
  PEM, as an alternative to ``certificate_id``.

Exactly one of ``certificate_id`` / ``certificate_pem`` must be supplied. The
response is a ``application/zip`` archive (not JSON) carrying three members —
``document.pdf`` (the original PDF, unchanged), ``signature.sig`` (the detached
envelope), and ``certificate.pem`` (the signer certificate) — so the three
download artifacts (R11.4) travel together. Signing metadata (algorithm and the
document SHA-256) is echoed in the ``X-Document-SHA256`` and ``X-Signature-Algorithm``
response headers for convenience.

``POST /verify`` — ``multipart/form-data`` with:

* ``document`` (file, required) — the original PDF. Validated as above.
* ``signature`` (file, required) — the detached ``.sig`` envelope.
* ``certificate`` (file, required) — the signer certificate PEM.

The response is a JSON :class:`VerificationResultResponse` (HTTP 200) carrying
the full structured result (R12.10). Verification never fails the request for a
"bad" signature; the outcome is always reported in the body (R12.9, R12.10).
"""

from __future__ import annotations

from pydantic import BaseModel


class VerificationResultResponse(BaseModel):
    """Structured verification result returned by ``POST /verify`` (R12.10).

    Mirrors :meth:`app.services.verification_service.VerificationResult.to_dict`:
    the overall Spanish label, the trust-independent ``signature_valid`` boolean
    (R12.9), the recomputed document digest, the signature algorithm, the
    certificate holder/issuer/serial, the validation instant, and the per-check
    boolean map. It is a plain response model (not a ``RequestModel``) because it
    carries only public, computed verification facts.
    """

    overall_label: str
    signature_valid: bool
    computed_sha256: str
    signature_algorithm: str
    certificate_holder: str
    certificate_issuer: str
    certificate_serial: str
    validation_date: str
    checks: dict[str, bool]

    @classmethod
    def from_result(cls, result) -> "VerificationResultResponse":  # noqa: ANN001
        """Build the response from a service ``VerificationResult``."""
        data = result.to_dict()
        return cls(
            overall_label=data["overall_label"],
            signature_valid=data["signature_valid"],
            computed_sha256=data["computed_sha256"],
            signature_algorithm=data["signature_algorithm"],
            certificate_holder=data["certificate_holder"],
            certificate_issuer=data["certificate_issuer"],
            certificate_serial=data["certificate_serial"],
            validation_date=data["validation_date"],
            checks=dict(data["checks"]),
        )
