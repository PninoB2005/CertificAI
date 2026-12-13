/**
 * Sign Document page (R11.4 UI).
 *
 * Collects a PDF, a selected certificate (fetched from `GET /api/certificates`),
 * the encrypted private key file the user downloaded at issuance, and the key
 * password; submits `POST /api/sign`; and on success offers the three DETACHED
 * artifacts for download (R11.4): the original PDF, the `.sig` signature file,
 * and the signer certificate.
 *
 * The signature is detached — it is NOT embedded in the PDF (R11.4). The page
 * states this explicitly so a user never believes the returned PDF itself
 * carries the signature. Wrong-password and key/certificate-mismatch errors
 * (backend 400, R11.2/R11.3) are surfaced verbatim from the normalized
 * `ApiError`.
 */
import { useEffect, useState, type FormEvent } from "react";
import { Link } from "react-router-dom";
import { Download, FileText, Info } from "lucide-react";
import { listCertificates, type Certificate } from "../api/certificates";
import {
  canDownload,
  signDocument,
  triggerBlobDownload,
  type SignResult,
} from "../api/signing";
import type { ApiError } from "../api/client";
import { AsyncBoundary, ErrorState, LoadingState } from "../components/states";
import { commonName } from "../lib/format";

export default function SignDocumentPage() {
  // Certificate list for the selector.
  const [certs, setCerts] = useState<Certificate[]>([]);
  const [certsLoading, setCertsLoading] = useState(true);
  const [certsError, setCertsError] = useState<string | null>(null);

  // Form fields.
  const [pdf, setPdf] = useState<File | null>(null);
  const [certificateId, setCertificateId] = useState<string>("");
  const [encryptedPrivateKey, setEncryptedPrivateKey] = useState<File | null>(
    null
  );
  const [keyPassword, setKeyPassword] = useState("");

  // Submit state.
  const [submitting, setSubmitting] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const [result, setResult] = useState<SignResult | null>(null);

  async function loadCerts() {
    setCertsLoading(true);
    setCertsError(null);
    try {
      const list = await listCertificates();
      setCerts(list);
      // Default the selector to the first valid certificate, if any.
      const firstValid = list.find((c) => c.status === "valid") ?? list[0];
      if (firstValid) setCertificateId(String(firstValid.id));
    } catch (err) {
      setCertsError((err as ApiError).message);
    } finally {
      setCertsLoading(false);
    }
  }

  useEffect(() => {
    void loadCerts();
  }, []);

  async function handleSubmit(event: FormEvent) {
    event.preventDefault();
    setError(null);

    if (!pdf) {
      setError("Choose a PDF to sign.");
      return;
    }
    if (!certificateId) {
      setError("Select a certificate to sign with.");
      return;
    }
    if (!encryptedPrivateKey) {
      setError("Upload your encrypted private key file.");
      return;
    }

    setSubmitting(true);
    try {
      const res = await signDocument({
        document: pdf,
        certificateId: Number(certificateId),
        encryptedPrivateKey,
        keyPassword,
      });
      setResult(res);
      // Clear the sensitive password once signing succeeds.
      setKeyPassword("");
    } catch (err) {
      setError((err as ApiError).message);
    } finally {
      setSubmitting(false);
    }
  }

  function downloadArchive(res: SignResult) {
    triggerBlobDownload(res.archive, res.archiveFilename);
  }

  if (result) {
    return (
      <section className="space-y-6">
        <header>
          <h2 className="text-xl font-semibold text-slate-900 dark:text-slate-100">
            Document signed
          </h2>
        </header>

        <div
          data-testid="detached-note"
          className="flex items-start gap-3 rounded-lg border border-sky-300 bg-sky-50 p-4 text-sky-900 dark:border-sky-700 dark:bg-sky-950 dark:text-sky-200"
        >
          <Info className="mt-0.5 h-5 w-5 shrink-0" aria-hidden="true" />
          <div>
            <p className="font-semibold">This is a detached signature.</p>
            <p className="mt-1 text-sm">
              The signature is <strong>not embedded</strong> inside the PDF. The
              original PDF is unchanged. The download below is a ZIP bundling all
              three files needed to verify the document: the original PDF, the{" "}
              <code>.sig</code> signature file, and the signer certificate.
            </p>
          </div>
        </div>

        <div className="rounded-lg border border-slate-200 bg-white p-6 shadow-sm dark:border-slate-700 dark:bg-slate-800">
          <dl className="grid grid-cols-1 gap-4 sm:grid-cols-2">
            <div>
              <dt className="text-sm font-medium text-slate-500 dark:text-slate-400">
                Signature algorithm
              </dt>
              <dd className="mt-1 text-sm text-slate-900 dark:text-slate-100">
                {result.algorithm}
              </dd>
            </div>
            <div>
              <dt className="text-sm font-medium text-slate-500 dark:text-slate-400">
                Document SHA-256
              </dt>
              <dd
                data-testid="sign-sha256"
                className="mt-1 break-all font-mono text-xs text-slate-900 dark:text-slate-100"
              >
                {result.documentSha256}
              </dd>
            </div>
          </dl>

          <div className="mt-6 flex flex-wrap items-center gap-3">
            <button
              type="button"
              onClick={() => downloadArchive(result)}
              disabled={!canDownload()}
              className="inline-flex items-center gap-2 rounded bg-indigo-600 px-3 py-2 text-sm font-medium text-white hover:bg-indigo-500 disabled:opacity-60"
            >
              <Download className="h-4 w-4" aria-hidden="true" />
              Download signed-document.zip
            </button>
          </div>

          <div className="mt-6">
            <button
              type="button"
              onClick={() => {
                setResult(null);
                setPdf(null);
                setEncryptedPrivateKey(null);
              }}
              className="text-sm font-medium text-indigo-600 underline hover:text-indigo-500 dark:text-indigo-400"
            >
              Sign another document
            </button>
          </div>
        </div>
      </section>
    );
  }

  return (
    <section className="space-y-6">
      <header>
        <h2 className="text-xl font-semibold text-slate-900 dark:text-slate-100">
          Sign Document
        </h2>
        <p className="mt-1 text-sm text-slate-600 dark:text-slate-400">
          Sign a PDF with one of your certificates. We compute the document's
          SHA-256 digest and sign it with your private key. The result is a{" "}
          <strong>detached</strong> signature file — the PDF itself is not
          modified.
        </p>
      </header>

      <AsyncBoundary
        loading={certsLoading}
        error={certsError}
        onRetry={loadCerts}
      >
        {certs.length === 0 ? (
          <div className="rounded-lg border border-slate-200 bg-white p-6 text-sm text-slate-600 shadow-sm dark:border-slate-700 dark:bg-slate-800 dark:text-slate-300">
            <p className="flex items-center gap-2">
              <FileText className="h-4 w-4" aria-hidden="true" />
              You have no certificates yet.{" "}
              <Link
                to="/certificates/request"
                className="font-medium text-indigo-600 underline dark:text-indigo-400"
              >
                Request one
              </Link>{" "}
              before signing.
            </p>
          </div>
        ) : (
          <form
            onSubmit={handleSubmit}
            aria-label="Sign document form"
            className="max-w-lg space-y-4 rounded-lg border border-slate-200 bg-white p-6 shadow-sm dark:border-slate-700 dark:bg-slate-800"
          >
            <label className="block text-sm">
              <span className="text-slate-700 dark:text-slate-300">
                PDF document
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
                Signing certificate
              </span>
              <select
                name="certificate_id"
                value={certificateId}
                onChange={(e) => setCertificateId(e.target.value)}
                className="mt-1 w-full rounded border border-slate-300 bg-white p-2 text-slate-900 dark:border-slate-600 dark:bg-slate-700 dark:text-slate-100"
              >
                {certs.map((c) => (
                  <option key={c.id} value={c.id} disabled={c.status !== "valid"}>
                    {commonName(c.subject)} — {c.serial_number}
                    {c.status !== "valid" ? ` (${c.status})` : ""}
                  </option>
                ))}
              </select>
            </label>

            <label className="block text-sm">
              <span className="text-slate-700 dark:text-slate-300">
                Encrypted private key file
              </span>
              <input
                type="file"
                name="encrypted_private_key"
                accept=".pem,.key,application/x-pem-file"
                required
                onChange={(e) =>
                  setEncryptedPrivateKey(e.target.files?.[0] ?? null)
                }
                className="mt-1 block w-full text-sm text-slate-700 file:mr-3 file:rounded file:border-0 file:bg-indigo-50 file:px-3 file:py-2 file:text-sm file:font-medium file:text-indigo-700 dark:text-slate-300 dark:file:bg-indigo-950 dark:file:text-indigo-300"
              />
              <span className="mt-1 block text-xs text-slate-500 dark:text-slate-400">
                The encrypted PKCS#8 key you downloaded when the certificate was
                issued. It is sent to decrypt and sign, and never stored.
              </span>
            </label>

            <label className="block text-sm">
              <span className="text-slate-700 dark:text-slate-300">
                Key password
              </span>
              <input
                type="password"
                name="key_password"
                required
                value={keyPassword}
                onChange={(e) => setKeyPassword(e.target.value)}
                className="mt-1 w-full rounded border border-slate-300 bg-white p-2 text-slate-900 dark:border-slate-600 dark:bg-slate-700 dark:text-slate-100"
              />
            </label>

            {error && <ErrorState message={error} />}
            {submitting && <LoadingState label="Signing document…" />}

            <button
              type="submit"
              disabled={submitting}
              className="w-full rounded bg-indigo-600 p-2 font-medium text-white hover:bg-indigo-500 disabled:opacity-60"
            >
              Sign document
            </button>
          </form>
        )}
      </AsyncBoundary>
    </section>
  );
}
