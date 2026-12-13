/**
 * Certificate detail page (R7.2, R8.1).
 *
 * Fetches one certificate by id and shows its subject, issuer, serial, validity
 * dates, signature algorithm, status, and public key (R7.2). A download button
 * fetches the certificate PEM and saves it client-side (R8.1); no private-key
 * material is ever involved (R8.2).
 */
import { useCallback, useEffect, useState } from "react";
import { Link, useParams } from "react-router-dom";
import { ArrowLeft, Download } from "lucide-react";
import {
  canDownload,
  downloadCertificate,
  getCertificate,
  type Certificate,
} from "../../api/certificates";
import type { ApiError } from "../../api/client";
import { AsyncBoundary } from "../../components/states";
import { StatusBadge } from "../../components/StatusBadge";
import { formatDateTime } from "../../lib/format";

function DetailRow({ label, value }: { label: string; value: string }) {
  return (
    <div className="grid grid-cols-1 gap-1 py-3 sm:grid-cols-3">
      <dt className="text-sm font-medium text-slate-500 dark:text-slate-400">
        {label}
      </dt>
      <dd className="text-sm text-slate-900 sm:col-span-2 dark:text-slate-100">
        {value}
      </dd>
    </div>
  );
}

export default function CertificateDetailPage() {
  const params = useParams<{ id: string }>();
  const certificateId = Number(params.id);
  const [certificate, setCertificate] = useState<Certificate | null>(null);
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState<string | null>(null);
  const [downloadError, setDownloadError] = useState<string | null>(null);

  const load = useCallback(async () => {
    setLoading(true);
    setError(null);
    try {
      setCertificate(await getCertificate(certificateId));
    } catch (err) {
      setError((err as ApiError).message);
    } finally {
      setLoading(false);
    }
  }, [certificateId]);

  useEffect(() => {
    void load();
  }, [load]);

  async function handleDownload() {
    if (!certificate) return;
    setDownloadError(null);
    try {
      await downloadCertificate(certificate);
    } catch (err) {
      setDownloadError((err as ApiError).message);
    }
  }

  return (
    <section className="space-y-6">
      <header className="flex items-center justify-between">
        <div>
          <Link
            to="/certificates"
            className="inline-flex items-center gap-1 text-sm text-indigo-600 hover:underline"
          >
            <ArrowLeft className="h-4 w-4" aria-hidden="true" />
            Back to certificates
          </Link>
          <h2 className="mt-2 text-xl font-semibold text-slate-900 dark:text-slate-100">
            Certificate details
          </h2>
        </div>
        {certificate && (
          <button
            type="button"
            onClick={handleDownload}
            disabled={!canDownload()}
            className="inline-flex items-center gap-2 rounded bg-indigo-600 px-3 py-2 text-sm font-medium text-white hover:bg-indigo-500 disabled:opacity-60"
          >
            <Download className="h-4 w-4" aria-hidden="true" />
            Download (PEM)
          </button>
        )}
      </header>

      <AsyncBoundary loading={loading} error={error} onRetry={load}>
        {certificate && (
          <div className="space-y-4">
            {downloadError && (
              <p role="alert" className="text-sm text-red-600 dark:text-red-400">
                {downloadError}
              </p>
            )}

            <div className="rounded-lg border border-slate-200 bg-white px-6 shadow-sm dark:border-slate-700 dark:bg-slate-800">
              <dl className="divide-y divide-slate-100 dark:divide-slate-700/60">
                <div className="grid grid-cols-1 gap-1 py-3 sm:grid-cols-3">
                  <dt className="text-sm font-medium text-slate-500 dark:text-slate-400">
                    Status
                  </dt>
                  <dd className="sm:col-span-2">
                    <StatusBadge status={certificate.status} />
                  </dd>
                </div>
                <DetailRow label="Subject" value={certificate.subject} />
                <DetailRow label="Issuer" value={certificate.issuer} />
                <DetailRow
                  label="Serial number"
                  value={certificate.serial_number}
                />
                <DetailRow
                  label="Issued"
                  value={formatDateTime(certificate.issued_at)}
                />
                <DetailRow
                  label="Expires"
                  value={formatDateTime(certificate.expires_at)}
                />
                <DetailRow
                  label="Signature algorithm"
                  value={certificate.signature_algorithm}
                />
              </dl>
            </div>

            <div className="rounded-lg border border-slate-200 bg-white p-6 shadow-sm dark:border-slate-700 dark:bg-slate-800">
              <h3 className="text-sm font-medium text-slate-500 dark:text-slate-400">
                Public key
              </h3>
              <pre className="mt-2 overflow-x-auto rounded bg-slate-50 p-3 font-mono text-xs text-slate-800 dark:bg-slate-900 dark:text-slate-200">
                {certificate.public_key_pem}
              </pre>
            </div>
          </div>
        )}
      </AsyncBoundary>
    </section>
  );
}
