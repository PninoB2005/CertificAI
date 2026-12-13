/**
 * Certificate API module and domain types (R6–R9).
 *
 * Mirrors the backend serializers (`app/schemas/certificate.py`) and the
 * endpoint contracts in the design doc so the certificate pages share one
 * typed surface over the Axios client. Every call goes through the shared
 * `api` instance, which attaches the JWT and normalizes errors to `ApiError`.
 *
 * Private-key material is never part of any list/detail/history response
 * (R6.3, R8.2, R11.5): only the one-time `POST /certificates/request` response
 * carries the encrypted PKCS#8 key, and it is streamed to the user once and
 * never persisted client-side.
 */
import { api } from "./client";

/** The three mutually exclusive certificate states (R7.3). */
export type CertificateStatus = "valid" | "expired" | "revoked";

/**
 * Supported key algorithms for a certificate request (design: RSA-2048 /
 * EC-P256). The wire values match the backend `KeyAlgorithm` literal exactly
 * (`app/schemas/certificate.py`): lowercase `"rsa"` / `"ec"`.
 */
export type KeyAlgorithm = "rsa" | "ec";

/**
 * Public view of an issued certificate (matches backend `CertificateRead`,
 * R7.1/R7.2). Contains only public artifacts — never any private key.
 */
export interface Certificate {
  id: number;
  serial_number: string;
  subject: string;
  issuer: string;
  public_key_pem: string;
  cert_pem: string;
  signature_algorithm: string;
  issued_at: string;
  expires_at: string;
  status: CertificateStatus;
  /** Holder display name, when the backend includes it on the list view. */
  holder_name?: string | null;
}

/** Response body of `GET /certificates` (matches `CertificateListResponse`). */
export interface CertificateListResponse {
  certificates: Certificate[];
}

/**
 * Request body for `POST /certificates/request` (R6.1, R6.3, R6.5).
 *
 * Field names match the backend `CertificateRequestCreate` schema exactly
 * (`app/schemas/certificate.py`): `key_password` and `key_algorithm`.
 */
export interface CertificateRequestPayload {
  /** Password that protects the downloaded encrypted PKCS#8 key (R6.5). */
  key_password: string;
  /** Key algorithm to generate for the certificate (`"rsa"` | `"ec"`). */
  key_algorithm: KeyAlgorithm;
}

/**
 * Response body of `POST /certificates/request` (R6.1–R6.4).
 *
 * Mirrors the backend `CertificateIssueResponse` (`app/schemas/certificate.py`):
 * the issued certificate metadata, the one-time encrypted private key, and the
 * AI risk level computed before issuance. `encrypted_private_key` is the PKCS#8
 * PEM the user must save now; the server does not persist it (R6.3) and will
 * not return it again.
 */
export interface CertificateRequestResponse {
  certificate: Certificate;
  /** One-time encrypted PKCS#8 private key PEM (R6.3). */
  encrypted_private_key: string;
  /** AI risk assessment computed before issuance (R6): `low` | `medium` | `high`. */
  risk_level: string;
}

/** A single certificate-history event (R9.1), reverse-chronological upstream. */
export interface CertificateEvent {
  event_type: "certificate_requested" | "certificate_issued" | "certificate_revoked";
  timestamp: string;
  description: string;
  serial_number?: string | null;
}

/** Response body of `GET /certificates/history` (R9.1). */
export interface CertificateHistoryResponse {
  events: CertificateEvent[];
}

/** List the caller's certificates; an admin receives every user's (R7.1/R7.4). */
export async function listCertificates(): Promise<Certificate[]> {
  const { data } = await api.get<CertificateListResponse>("/certificates");
  return data.certificates;
}

/** Fetch one certificate's details (R7.2). */
export async function getCertificate(id: number): Promise<Certificate> {
  const { data } = await api.get<Certificate>(`/certificates/${id}`);
  return data;
}

/** Submit a certificate request and receive the one-time encrypted key (R6). */
export async function requestCertificate(
  payload: CertificateRequestPayload
): Promise<CertificateRequestResponse> {
  const { data } = await api.post<CertificateRequestResponse>(
    "/certificates/request",
    payload
  );
  return data;
}

/** Fetch the caller's certificate history (R9.1). */
export async function getHistory(): Promise<CertificateEvent[]> {
  const { data } = await api.get<CertificateHistoryResponse>(
    "/certificates/history"
  );
  return data.events;
}

/**
 * Download a certificate as PEM (R8.1).
 *
 * Fetches the PEM bytes as text (the download endpoint returns PEM/CRT) and
 * triggers a browser download named by the serial number. Kept here so the
 * detail page stays declarative.
 */
export async function downloadCertificate(cert: Certificate): Promise<void> {
  const { data } = await api.get<string>(`/certificates/${cert.id}/download`, {
    responseType: "text",
  });
  triggerTextDownload(
    data,
    `certificate-${cert.serial_number}.pem`,
    "application/x-pem-file"
  );
}

/**
 * Trigger a client-side text download via a transient object URL.
 *
 * Used for the certificate PEM (R8.1) and the one-time encrypted private key
 * (R6.3). Guards on `document`/`URL` so it is a no-op under non-browser
 * environments; callers that must know whether a download fired should check
 * `canDownload()` first.
 */
export function triggerTextDownload(
  contents: string,
  filename: string,
  mimeType = "text/plain"
): void {
  if (!canDownload()) return;
  const blob = new Blob([contents], { type: mimeType });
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
