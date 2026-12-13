/**
 * Verify Signature page (R12.3–R12.8, R12.10 UI).
 *
 * Uploads an original PDF, a detached `.sig` signature file, and a signer
 * certificate; submits `POST /api/verify`; and renders the structured result:
 * the overall outcome label prominently (one of the six labels, each with
 * distinct styling — R12.3–R12.8), the mathematical signature validity shown
 * SEPARATELY from the trust outcome (R12.9), and the technical details
 * required by R12.10 (computed SHA-256, algorithm, holder, issuer, validation
 * date, and the per-check result map).
 *
 * Verification never throws for a negative outcome — the backend returns 200
 * with a structured result (design.md), so a thrown error here is a
 * transport/validation failure, not a "not valid" verdict.
 */
import { useState, type FormEvent } from "react";
import { CheckCircle2, ShieldCheck, ShieldX, XCircle } from "lucide-react";
import {
  verifySignature,
  type OutcomeLabel,
  type VerificationResult,
} from "../api/signing";
import type { ApiError } from "../api/client";
import { ErrorState, LoadingState } from "../components/states";
import { commonName, formatDateTime } from "../lib/format";

/**
 * Distinct styling per outcome label (R12.3–R12.8). Only `FIRMA VÁLIDA` is a
 * success state (green); the five failure labels are visually distinct so a
 * user can tell an altered document from an untrusted certificate at a glance.
 */
const OUTCOME_STYLES: Record<OutcomeLabel, string> = {
  "FIRMA VÁLIDA":
    "border-green-300 bg-green-50 text-green-900 dark:border-green-700 dark:bg-green-950 dark:text-green-200",
  "DOCUMENTO ALTERADO":
    "border-red-300 bg-red-50 text-red-900 dark:border-red-700 dark:bg-red-950 dark:text-red-200",
  "FIRMA INVÁLIDA":
    "border-rose-300 bg-rose-50 text-rose-900 dark:border-rose-700 dark:bg-rose-950 dark:text-rose-200",
  "CERTIFICADO VENCIDO":
    "border-amber-300 bg-amber-50 text-amber-900 dark:border-amber-700 dark:bg-amber-950 dark:text-amber-200",
  "CERTIFICADO REVOCADO":
    "border-orange-300 bg-orange-50 text-orange-900 dark:border-orange-700 dark:bg-orange-950 dark:text-orange-200",
  "CERTIFICADO NO CONFIABLE":
    "border-purple-300 bg-purple-50 text-purple-900 dark:border-purple-700 dark:bg-purple-950 dark:text-purple-200",
};

/** A readable, human sentence describing each outcome. */
const OUTCOME_SUMMARY: Record<OutcomeLabel, string> = {
  "FIRMA VÁLIDA":
    "The signature is valid and the certificate is trusted, in-date, and not revoked.",
  "DOCUMENTO ALTERADO":
    "The document's hash does not match the signed hash — the PDF was altered after signing.",
  "FIRMA INVÁLIDA":
    "The signature failed cryptographic verification against the certificate's public key.",
  "CERTIFICADO VENCIDO": "The signer certificate has expired.",
  "CERTIFICADO REVOCADO":
    "The signer certificate appears in the revocation list (CRL).",
  "CERTIFICADO NO CONFIABLE":
    "The certificate was not issued by the trusted Root CA.",
};

/** Turn a snake_case check key into a readable label. */
function checkLabel(key: string): string {
  return key
    .replace(/_/g, " ")
    .replace(/\b\w/g, (ch) => ch.toUpperCase());
}

function OutcomeBanner({ result }: { result: VerificationResult }) {
  const ok = result.overall_label === "FIRMA VÁLIDA";
  const Icon = ok ? ShieldCheck : ShieldX;
  return (
    <div
      role="status"
      data-testid="outcome-banner"
      data-label={result.overall_label}
      className={`flex items-start gap-3 rounded-lg border p-4 ${OUTCOME_STYLES[result.overall_label]}`}
    >
      <Icon className="mt-0.5 h-6 w-6 shrink-0" aria-hidden="true" />
      <div>
        <p className="text-lg font-bold tracking-wide">
          {result.overall_label}
        </p>
        <p className="mt-1 text-sm">{OUTCOME_SUMMARY[result.overall_label]}</p>
      </div>
    </div>
  );
}

export default function VerifySignaturePage() {
  const [pdf, setPdf] = useState<File | null>(null);
  const [signature, setSignature] = useState<File | null>(null);
  const [certificate, setCertificate] = useState<File | null>(null);

  const [loading, setLoading] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const [result, setResult] = useState<VerificationResult | null>(null);

  async function handleSubmit(event: FormEvent) {
    event.preventDefault();
    setError(null);

    if (!pdf || !signature || !certificate) {
      setError("Upload the PDF, the .sig signature file, and the certificate.");
      return;
    }

    setLoading(true);
    setResult(null);
    try {
      const res = await verifySignature({
        document: pdf,
        signature,
        certificate,
      });
      setResult(res);
    } catch (err) {
      setError((err as ApiError).message);
    } finally {
      setLoading(false);
    }
  }

  return (
    <section className="space-y-6">
      <header>
        <h2 className="text-xl font-semibold text-slate-900 dark:text-slate-100">
          Verify Signature
        </h2>
        <p className="mt-1 text-sm text-slate-600 dark:text-slate-400">
          Upload the original PDF, its detached <code>.sig</code> signature
          file, and the signer certificate. We recompute the document hash,
          verify the signature, and check the certificate's trust chain,
          validity, and revocation status.
        </p>
      </header>

      <form
        onSubmit={handleSubmit}
        aria-label="Verify signature form"
        className="max-w-lg space-y-4 rounded-lg border border-slate-200 bg-white p-6 shadow-sm dark:border-slate-700 dark:bg-slate-800"
      >
        <label className="block text-sm">
          <span className="text-slate-700 dark:text-slate-300">
            Original PDF
          </span>
          <input
            type="file"
            name="pdf"
            accept="application/pdf,.pdf"
            required
            onChange={(e) => setPdf(e.target.files?.[0] ?? null)}
            className="mt-1 block w-full text-sm text-slate-700 file:mr-3 file:rounded file:border-0 file:bg-indigo-50 file:px-3 file:py-2 file:text-sm file:font-medium file:text-indigo-700 dark:text-slate-300 dark:file:bg-indigo-950 dark:file:text-indigo-300"
          />
        </label>

        <label className="block text-sm">
          <span className="text-slate-700 dark:text-slate-300">
            Signature file (.sig)
          </span>
          <input
            type="file"
            name="signature"
            accept=".sig,application/json"
            required
            onChange={(e) => setSignature(e.target.files?.[0] ?? null)}
            className="mt-1 block w-full text-sm text-slate-700 file:mr-3 file:rounded file:border-0 file:bg-indigo-50 file:px-3 file:py-2 file:text-sm file:font-medium file:text-indigo-700 dark:text-slate-300 dark:file:bg-indigo-950 dark:file:text-indigo-300"
          />
        </label>

        <label className="block text-sm">
          <span className="text-slate-700 dark:text-slate-300">
            Signer certificate
          </span>
          <input
            type="file"
            name="certificate"
            accept=".pem,.crt,.cer,application/x-pem-file"
            required
            onChange={(e) => setCertificate(e.target.files?.[0] ?? null)}
            className="mt-1 block w-full text-sm text-slate-700 file:mr-3 file:rounded file:border-0 file:bg-indigo-50 file:px-3 file:py-2 file:text-sm file:font-medium file:text-indigo-700 dark:text-slate-300 dark:file:bg-indigo-950 dark:file:text-indigo-300"
          />
        </label>

        {error && <ErrorState message={error} />}
        {loading && <LoadingState label="Verifying signature…" />}

        <button
          type="submit"
          disabled={loading}
          className="w-full rounded bg-indigo-600 p-2 font-medium text-white hover:bg-indigo-500 disabled:opacity-60"
        >
          Verify signature
        </button>
      </form>

      {result && (
        <div className="space-y-6" data-testid="verify-result">
          <OutcomeBanner result={result} />

          {/* Signature validity reported separately from the trust outcome (R12.9). */}
          <div
            data-testid="signature-validity"
            className="flex items-center gap-2 rounded-lg border border-slate-200 bg-white p-4 text-sm shadow-sm dark:border-slate-700 dark:bg-slate-800"
          >
            {result.signature_valid ? (
              <CheckCircle2
                className="h-5 w-5 text-green-600 dark:text-green-400"
                aria-hidden="true"
              />
            ) : (
              <XCircle
                className="h-5 w-5 text-red-600 dark:text-red-400"
                aria-hidden="true"
              />
            )}
            <span className="text-slate-700 dark:text-slate-300">
              Cryptographic signature:{" "}
              <strong>
                {result.signature_valid ? "valid" : "invalid"}
              </strong>{" "}
              <span className="text-slate-500 dark:text-slate-400">
                (reported independently of the certificate's trust status)
              </span>
            </span>
          </div>

          {/* Technical details (R12.10). */}
          <div className="rounded-lg border border-slate-200 bg-white p-6 shadow-sm dark:border-slate-700 dark:bg-slate-800">
            <h3 className="text-sm font-semibold text-slate-900 dark:text-slate-100">
              Technical details
            </h3>
            <dl className="mt-4 grid grid-cols-1 gap-4 sm:grid-cols-2">
              <div className="sm:col-span-2">
                <dt className="text-sm font-medium text-slate-500 dark:text-slate-400">
                  Computed SHA-256
                </dt>
                <dd
                  data-testid="detail-sha256"
                  className="mt-1 break-all font-mono text-xs text-slate-900 dark:text-slate-100"
                >
                  {result.computed_sha256}
                </dd>
              </div>
              <div>
                <dt className="text-sm font-medium text-slate-500 dark:text-slate-400">
                  Signature algorithm
                </dt>
                <dd className="mt-1 text-sm text-slate-900 dark:text-slate-100">
                  {result.signature_algorithm}
                </dd>
              </div>
              <div>
                <dt className="text-sm font-medium text-slate-500 dark:text-slate-400">
                  Validation date
                </dt>
                <dd className="mt-1 text-sm text-slate-900 dark:text-slate-100">
                  {formatDateTime(result.validation_date)}
                </dd>
              </div>
              <div>
                <dt className="text-sm font-medium text-slate-500 dark:text-slate-400">
                  Certificate holder
                </dt>
                <dd className="mt-1 text-sm text-slate-900 dark:text-slate-100">
                  {commonName(result.certificate_holder)}
                </dd>
              </div>
              <div>
                <dt className="text-sm font-medium text-slate-500 dark:text-slate-400">
                  Certificate issuer
                </dt>
                <dd className="mt-1 text-sm text-slate-900 dark:text-slate-100">
                  {commonName(result.certificate_issuer)}
                </dd>
              </div>
              <div>
                <dt className="text-sm font-medium text-slate-500 dark:text-slate-400">
                  Certificate serial
                </dt>
                <dd className="mt-1 break-all font-mono text-xs text-slate-900 dark:text-slate-100">
                  {result.certificate_serial}
                </dd>
              </div>
            </dl>

            {/* Per-check result map (R12.10). */}
            <h4 className="mt-6 text-sm font-semibold text-slate-900 dark:text-slate-100">
              Per-check results
            </h4>
            <ul
              data-testid="per-check-results"
              className="mt-2 divide-y divide-slate-100 dark:divide-slate-700"
            >
              {Object.entries(result.checks).map(([key, passed]) => (
                <li
                  key={key}
                  className="flex items-center justify-between py-2 text-sm"
                >
                  <span className="text-slate-700 dark:text-slate-300">
                    {checkLabel(key)}
                  </span>
                  <span
                    className={`inline-flex items-center gap-1 font-medium ${
                      passed
                        ? "text-green-700 dark:text-green-400"
                        : "text-red-700 dark:text-red-400"
                    }`}
                  >
                    {passed ? (
                      <CheckCircle2 className="h-4 w-4" aria-hidden="true" />
                    ) : (
                      <XCircle className="h-4 w-4" aria-hidden="true" />
                    )}
                    {passed ? "Pass" : "Fail"}
                  </span>
                </li>
              ))}
            </ul>
          </div>

          <button
            type="button"
            onClick={() => {
              setResult(null);
              setPdf(null);
              setSignature(null);
              setCertificate(null);
            }}
            className="text-sm font-medium text-indigo-600 underline hover:text-indigo-500 dark:text-indigo-400"
          >
            Verify another document
          </button>
        </div>
      )}
    </section>
  );
}
