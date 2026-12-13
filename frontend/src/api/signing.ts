/**
 * Signing + verification API module and domain types (R11, R12).
 *
 * This is the single centralized surface over `POST /api/sign` and
 * `POST /api/verify`. The field names, response shapes, and labels below are
 * reconciled against the authoritative backend contract (backend task 23,
 * confirmed at the Phase 3 checkpoint, task 25):
 *
 *   POST /api/sign    multipart fields: `document` (PDF file),
 *                     `encrypted_private_key` (file), `key_password` (form),
 *                     and exactly one of `certificate_id` / `certificate_pem`.
 *                     -> 200 `application/zip` named `signed-document.zip`
 *                        containing `document.pdf`, `signature.sig`, and
 *                        `certificate.pem`; plus the response headers
 *                        `X-Document-SHA256` and `X-Signature-Algorithm`.
 *                        Errors: 400 {detail:{code:
 *                        key_decrypt_failed|key_cert_mismatch}}, 422 upload/
 *                        selection, 404 unknown certificate_id.
 *   POST /api/verify  multipart fields: `document` (PDF), `signature` (.sig),
 *                     `certificate` (PEM).
 *                     -> 200 JSON {@link VerificationResult} (keys below).
 *                        Malformed `.sig` -> 422 {detail:{code:
 *                        invalid_envelope}}.
 *
 * The pages consume only the typed helpers below and never hard-code a field
 * name, header name, or JSON key.
 */
import { api } from "./client";

// ---------------------------------------------------------------------------
// Overall outcome labels (R12.3–R12.8). Exactly the six Spanish labels from
// the requirements. Kept as a const tuple so the union type and the styling
// map in the Verify page stay in lockstep.
// ---------------------------------------------------------------------------

/** The six mutually exclusive verification outcome labels (R12.3–R12.8). */
export const OUTCOME_LABELS = [
  "FIRMA VÁLIDA",
  "DOCUMENTO ALTERADO",
  "FIRMA INVÁLIDA",
  "CERTIFICADO VENCIDO",
  "CERTIFICADO REVOCADO",
  "CERTIFICADO NO CONFIABLE",
] as const;

/** Union of the six overall outcome labels. */
export type OutcomeLabel = (typeof OUTCOME_LABELS)[number];

// ---------------------------------------------------------------------------
// Response header names echoed by POST /api/sign (backend task 23).
// ---------------------------------------------------------------------------

const HEADER_DOCUMENT_SHA256 = "x-document-sha256";
const HEADER_SIGNATURE_ALGORITHM = "x-signature-algorithm";

// ---------------------------------------------------------------------------
// Sign
// ---------------------------------------------------------------------------

/** Inputs the Sign Document page collects for `POST /api/sign` (R11.1). */
export interface SignRequest {
  /** The PDF to sign — multipart field `document` (R11.1). */
  document: File;
  /** The id of the signer's selected certificate — field `certificate_id`. */
  certificateId: number;
  /**
   * The encrypted PKCS#8 private key file the user downloaded at issuance —
   * multipart field `encrypted_private_key`.
   */
  encryptedPrivateKey: File;
  /** Password that decrypts the private key — field `key_password` (R11.2). */
  keyPassword: string;
}

/**
 * Normalized result of a successful sign.
 *
 * The backend returns a single `application/zip` archive (`signed-document.zip`)
 * bundling the three detached artifacts (R11.4): the original PDF, the detached
 * `.sig` envelope, and the signer certificate PEM. The ZIP is kept as a Blob
 * for a one-click download (no client-side ZIP library needed), and the signing
 * metadata is read from the `X-Document-SHA256` / `X-Signature-Algorithm`
 * response headers so the UI can display it without unzipping.
 */
export interface SignResult {
  /** The `signed-document.zip` archive (original PDF + `.sig` + certificate). */
  archive: Blob;
  /** Suggested filename for the archive download. */
  archiveFilename: string;
  /** SHA-256 of the signed document, hex — from `X-Document-SHA256` (R11.1). */
  documentSha256: string;
  /** Signature algorithm — from `X-Signature-Algorithm` (R11.1). */
  algorithm: string;
}

/**
 * Sign a PDF (R11.1–R11.4).
 *
 * Posts the multipart form and returns a {@link SignResult} carrying the ZIP
 * archive and the signing metadata from the response headers. On wrong password
 * (`key_decrypt_failed`) or key/cert mismatch (`key_cert_mismatch`) the backend
 * responds 400; the normalized `ApiError` message is surfaced by the page.
 */
export async function signDocument(req: SignRequest): Promise<SignResult> {
  const form = new FormData();
  form.append("document", req.document);
  form.append("encrypted_private_key", req.encryptedPrivateKey);
  form.append("key_password", req.keyPassword);
  form.append("certificate_id", String(req.certificateId));

  const response = await api.post<Blob>("/sign", form, {
    responseType: "blob",
  });

  const headers = response.headers as Record<string, string>;
  return {
    archive: response.data,
    archiveFilename: "signed-document.zip",
    documentSha256: headers[HEADER_DOCUMENT_SHA256] ?? "",
    algorithm: headers[HEADER_SIGNATURE_ALGORITHM] ?? "",
  };
}

// ---------------------------------------------------------------------------
// Verify
// ---------------------------------------------------------------------------

/** Inputs the Verify Signature page collects for `POST /api/verify` (R12.1). */
export interface VerifyRequest {
  /** The original PDF — multipart field `document` (R12.1). */
  document: File;
  /** The detached `.sig` signature file — field `signature` (R12.1). */
  signature: File;
  /** The signer certificate — field `certificate` (R12.1). */
  certificate: File;
}

/**
 * Structured verification result (R12.10).
 *
 * The keys mirror the backend `VerificationResultResponse` exactly
 * (`app/schemas/signing.py`): the overall label, the trust-independent
 * `signature_valid` boolean (R12.9), the recomputed digest, the algorithm, the
 * certificate holder/issuer/serial, the validation instant, and the per-check
 * boolean map.
 */
export interface VerificationResult {
  /** Overall trust outcome — one of the six labels (R12.3–R12.8). */
  overall_label: OutcomeLabel;
  /**
   * Mathematical validity of the signature, reported SEPARATELY from the trust
   * outcome (R12.9). A signature can be cryptographically valid while the
   * certificate is expired, revoked, or untrusted.
   */
  signature_valid: boolean;
  /** Recomputed SHA-256 of the PDF, hex (R12.10). */
  computed_sha256: string;
  /** Signature algorithm used (R12.10). */
  signature_algorithm: string;
  /** Certificate holder / subject (R12.10). */
  certificate_holder: string;
  /** Certificate issuer (R12.10). */
  certificate_issuer: string;
  /** Certificate serial number (R12.10). */
  certificate_serial: string;
  /** When the verification ran, ISO-8601 (R12.10). */
  validation_date: string;
  /** Per-check result map: check name -> passed (R12.10). */
  checks: Record<string, boolean>;
}

/**
 * Verify a detached signature (R12.1–R12.10).
 *
 * The backend never raises for an "invalid" outcome: it returns 200 with a
 * structured {@link VerificationResult} so every check is reported. A malformed
 * `.sig` envelope is the one client error (422 `invalid_envelope`); a thrown
 * `ApiError` therefore means a transport/validation failure, not a negative
 * verification outcome.
 */
export async function verifySignature(
  req: VerifyRequest
): Promise<VerificationResult> {
  const form = new FormData();
  form.append("document", req.document);
  form.append("signature", req.signature);
  form.append("certificate", req.certificate);

  const { data } = await api.post<VerificationResult>("/verify", form);
  return data;
}

// ---------------------------------------------------------------------------
// Download helpers for the signed artifacts (R11.4).
// ---------------------------------------------------------------------------

/** Trigger a browser download of a binary/text Blob via a transient URL. */
export function triggerBlobDownload(blob: Blob, filename: string): void {
  if (!canDownload()) return;
  const url = URL.createObjectURL(blob);
  const anchor = document.createElement("a");
  anchor.href = url;
  anchor.download = filename;
  document.body.appendChild(anchor);
  anchor.click();
  document.body.removeChild(anchor);
  URL.revokeObjectURL(url);
}

/** Whether the current environment can perform a browser download. */
export function canDownload(): boolean {
  return (
    typeof document !== "undefined" &&
    typeof URL !== "undefined" &&
    typeof URL.createObjectURL === "function"
  );
}
