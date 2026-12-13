/**
 * Request Certificate page (R6 UI).
 *
 * Collects a key-protection password (with a policy hint, R6.5) and a key type
 * (RSA / EC), submits `POST /api/certificates/request`, and on success triggers
 * the one-time download of the encrypted PKCS#8 private key and shows a loud
 * "save this now — it will not be shown again" warning (R6.3).
 *
 * The server never persists the private key, so this page is the user's single
 * chance to save it. The download is attempted automatically and also offered
 * as an explicit button in case the automatic download was blocked.
 */
import { useState, type FormEvent } from "react";
import { Link } from "react-router-dom";
import { AlertTriangle, Download } from "lucide-react";
import {
  canDownload,
  requestCertificate,
  triggerTextDownload,
  type CertificateRequestResponse,
  type KeyAlgorithm,
} from "../../api/certificates";
import type { ApiError } from "../../api/client";
import { ErrorState, LoadingState } from "../../components/states";
import { StatusBadge } from "../../components/StatusBadge";
import { formatDate } from "../../lib/format";

/** Mirrors the backend password policy clauses (R1.4/R6.5) for the UI hint. */
const POLICY_HINT =
  "At least 12 characters with an uppercase letter, a lowercase letter, a digit, and a symbol.";

function keyFilename(serial: string): string {
  return `private-key-${serial}.pem`;
}

export default function RequestCertificatePage() {
  const [keyPassword, setKeyPassword] = useState("");
  const [confirmPassword, setConfirmPassword] = useState("");
  const [keyAlgorithm, setKeyAlgorithm] = useState<KeyAlgorithm>("rsa");
  const [loading, setLoading] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const [result, setResult] = useState<CertificateRequestResponse | null>(null);

  function downloadKey(res: CertificateRequestResponse): void {
    triggerTextDownload(
      res.encrypted_private_key,
      keyFilename(res.certificate.serial_number),
      "application/x-pem-file"
    );
  }

  async function handleSubmit(event: FormEvent) {
    event.preventDefault();
    setError(null);

    if (keyPassword !== confirmPassword) {
      setError("The passwords do not match.");
      return;
    }

    setLoading(true);
    try {
      const res = await requestCertificate({
        key_password: keyPassword,
        key_algorithm: keyAlgorithm,
      });
      setResult(res);
      // Clear sensitive input once the request succeeds.
      setKeyPassword("");
      setConfirmPassword("");
      // Attempt the one-time download immediately (R6.3).
      downloadKey(res);
    } catch (err) {
      setError((err as ApiError).message);
    } finally {
      setLoading(false);
    }
  }

  if (result) {
    const cert = result.certificate;
    return (
      <section className="space-y-6">
        <header>
          <h2 className="text-xl font-semibold text-slate-900 dark:text-slate-100">
            Certificate issued
          </h2>
        </header>

        <div
          role="alert"
          data-testid="key-warning"
          className="flex items-start gap-3 rounded-lg border border-amber-300 bg-amber-50 p-4 text-amber-900 dark:border-amber-700 dark:bg-amber-950 dark:text-amber-200"
        >
          <AlertTriangle className="mt-0.5 h-5 w-5 shrink-0" aria-hidden="true" />
          <div>
            <p className="font-semibold">
              Save your encrypted private key now — it will not be shown again.
            </p>
            <p className="mt-1 text-sm">
              The server does not keep a copy of your private key. If you lose
              this file or forget its password, you will have to request a new
              certificate. Keep the file and its password safe; you will need
              both every time you sign a document.
            </p>
          </div>
        </div>

        <div className="rounded-lg border border-slate-200 bg-white p-6 shadow-sm dark:border-slate-700 dark:bg-slate-800">
          <dl className="grid grid-cols-1 gap-4 sm:grid-cols-2">
            <div>
              <dt className="text-sm font-medium text-slate-500 dark:text-slate-400">
                Serial number
              </dt>
              <dd className="mt-1 font-mono text-sm text-slate-900 dark:text-slate-100">
                {cert.serial_number}
              </dd>
            </div>
            <div>
              <dt className="text-sm font-medium text-slate-500 dark:text-slate-400">
                Status
              </dt>
              <dd className="mt-1">
                <StatusBadge status={cert.status} />
              </dd>
            </div>
            <div>
              <dt className="text-sm font-medium text-slate-500 dark:text-slate-400">
                Signature algorithm
              </dt>
              <dd className="mt-1 text-sm text-slate-900 dark:text-slate-100">
                {cert.signature_algorithm}
              </dd>
            </div>
            <div>
              <dt className="text-sm font-medium text-slate-500 dark:text-slate-400">
                Expires
              </dt>
              <dd className="mt-1 text-sm text-slate-900 dark:text-slate-100">
                {formatDate(cert.expires_at)}
              </dd>
            </div>
          </dl>

          <div className="mt-6 flex flex-wrap items-center gap-3">
            <button
              type="button"
              onClick={() => downloadKey(result)}
              disabled={!canDownload()}
              className="inline-flex items-center gap-2 rounded bg-indigo-600 px-3 py-2 text-sm font-medium text-white hover:bg-indigo-500 disabled:opacity-60"
            >
              <Download className="h-4 w-4" aria-hidden="true" />
              Download encrypted private key
            </button>
            <Link
              to={`/certificates/${cert.id}`}
              className="rounded border border-slate-300 px-3 py-2 text-sm font-medium text-slate-700 hover:bg-slate-50 dark:border-slate-600 dark:text-slate-200 dark:hover:bg-slate-700"
            >
              View certificate
            </Link>
          </div>
        </div>
      </section>
    );
  }

  return (
    <section className="space-y-6">
      <header>
        <h2 className="text-xl font-semibold text-slate-900 dark:text-slate-100">
          Request Certificate
        </h2>
        <p className="mt-1 text-sm text-slate-600 dark:text-slate-400">
          The CA generates your key pair and signs a certificate for your
          digital identity. Your private key is encrypted with the password
          below and downloaded once — the server never keeps it.
        </p>
      </header>

      <form
        onSubmit={handleSubmit}
        aria-label="Request certificate form"
        className="max-w-lg space-y-4 rounded-lg border border-slate-200 bg-white p-6 shadow-sm dark:border-slate-700 dark:bg-slate-800"
      >
        <label className="block text-sm">
          <span className="text-slate-700 dark:text-slate-300">Key type</span>
          <select
            name="key_algorithm"
            value={keyAlgorithm}
            onChange={(e) => setKeyAlgorithm(e.target.value as KeyAlgorithm)}
            className="mt-1 w-full rounded border border-slate-300 bg-white p-2 text-slate-900 dark:border-slate-600 dark:bg-slate-700 dark:text-slate-100"
          >
            <option value="rsa">RSA 2048 (RSA-PSS / SHA-256)</option>
            <option value="ec">EC P-256 (ECDSA / SHA-256)</option>
          </select>
        </label>

        <label className="block text-sm">
          <span className="text-slate-700 dark:text-slate-300">
            Key-protection password
          </span>
          <input
            type="password"
            name="key_password"
            required
            value={keyPassword}
            onChange={(e) => setKeyPassword(e.target.value)}
            className="mt-1 w-full rounded border border-slate-300 bg-white p-2 text-slate-900 dark:border-slate-600 dark:bg-slate-700 dark:text-slate-100"
          />
          <span className="mt-1 block text-xs text-slate-500 dark:text-slate-400">
            {POLICY_HINT}
          </span>
        </label>

        <label className="block text-sm">
          <span className="text-slate-700 dark:text-slate-300">
            Confirm password
          </span>
          <input
            type="password"
            name="confirm_password"
            required
            value={confirmPassword}
            onChange={(e) => setConfirmPassword(e.target.value)}
            className="mt-1 w-full rounded border border-slate-300 bg-white p-2 text-slate-900 dark:border-slate-600 dark:bg-slate-700 dark:text-slate-100"
          />
        </label>

        {error && <ErrorState message={error} />}
        {loading && <LoadingState label="Issuing certificate…" />}

        <button
          type="submit"
          disabled={loading}
          className="w-full rounded bg-indigo-600 p-2 font-medium text-white hover:bg-indigo-500 disabled:opacity-60"
        >
          Request certificate
        </button>
      </form>
    </section>
  );
}
