/**
 * My Certificates page (R7.1, R7.4).
 *
 * Lists the caller's certificates (an admin sees every user's) in a table
 * showing holder name, serial number, issuer, issue date, expiration, signature
 * algorithm, and a colored status badge. Each row links to the certificate's
 * detail view (R7.2). Loading and error states come from the shared
 * `AsyncBoundary` (R17.4).
 */
import { useCallback, useEffect, useState } from "react";
import { Link } from "react-router-dom";
import {
  listCertificates,
  type Certificate,
} from "../../api/certificates";
import type { ApiError } from "../../api/client";
import { AsyncBoundary } from "../../components/states";
import { StatusBadge } from "../../components/StatusBadge";
import { commonName, formatDate } from "../../lib/format";

function holderName(cert: Certificate): string {
  return cert.holder_name ?? commonName(cert.subject);
}

export default function CertificatesPage() {
  const [certificates, setCertificates] = useState<Certificate[]>([]);
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState<string | null>(null);

  const load = useCallback(async () => {
    setLoading(true);
    setError(null);
    try {
      setCertificates(await listCertificates());
    } catch (err) {
      setError((err as ApiError).message);
    } finally {
      setLoading(false);
    }
  }, []);

  useEffect(() => {
    void load();
  }, [load]);

  return (
    <section className="space-y-6">
      <header className="flex items-center justify-between">
        <div>
          <h2 className="text-xl font-semibold text-slate-900 dark:text-slate-100">
            My Certificates
          </h2>
          <p className="mt-1 text-sm text-slate-600 dark:text-slate-400">
            Certificates issued to you by the CertificAI certificate authority.
          </p>
        </div>
        <Link
          to="/certificates/request"
          className="rounded bg-indigo-600 px-3 py-2 text-sm font-medium text-white hover:bg-indigo-500"
        >
          Request certificate
        </Link>
      </header>

      <AsyncBoundary loading={loading} error={error} onRetry={load}>
        {certificates.length === 0 ? (
          <p className="rounded-lg border border-dashed border-slate-300 p-6 text-center text-slate-600 dark:border-slate-600 dark:text-slate-400">
            You have no certificates yet.{" "}
            <Link
              to="/certificates/request"
              className="font-medium text-indigo-600"
            >
              Request your first certificate
            </Link>
            .
          </p>
        ) : (
          <div className="overflow-x-auto rounded-lg border border-slate-200 bg-white shadow-sm dark:border-slate-700 dark:bg-slate-800">
            <table className="min-w-full divide-y divide-slate-200 dark:divide-slate-700">
              <thead className="bg-slate-50 dark:bg-slate-900/40">
                <tr>
                  {[
                    "Holder",
                    "Serial",
                    "Issuer",
                    "Issued",
                    "Expires",
                    "Algorithm",
                    "Status",
                  ].map((heading) => (
                    <th
                      key={heading}
                      scope="col"
                      className="px-4 py-3 text-left text-xs font-semibold uppercase tracking-wide text-slate-500 dark:text-slate-400"
                    >
                      {heading}
                    </th>
                  ))}
                </tr>
              </thead>
              <tbody className="divide-y divide-slate-100 dark:divide-slate-700/60">
                {certificates.map((cert) => (
                  <tr
                    key={cert.id}
                    className="hover:bg-slate-50 dark:hover:bg-slate-700/30"
                  >
                    <td className="px-4 py-3 text-sm text-slate-900 dark:text-slate-100">
                      <Link
                        to={`/certificates/${cert.id}`}
                        className="font-medium text-indigo-600 hover:underline"
                      >
                        {holderName(cert)}
                      </Link>
                    </td>
                    <td className="px-4 py-3 font-mono text-xs text-slate-600 dark:text-slate-400">
                      {cert.serial_number}
                    </td>
                    <td className="px-4 py-3 text-sm text-slate-600 dark:text-slate-400">
                      {commonName(cert.issuer)}
                    </td>
                    <td className="px-4 py-3 text-sm text-slate-600 dark:text-slate-400">
                      {formatDate(cert.issued_at)}
                    </td>
                    <td className="px-4 py-3 text-sm text-slate-600 dark:text-slate-400">
                      {formatDate(cert.expires_at)}
                    </td>
                    <td className="px-4 py-3 text-sm text-slate-600 dark:text-slate-400">
                      {cert.signature_algorithm}
                    </td>
                    <td className="px-4 py-3">
                      <StatusBadge status={cert.status} />
                    </td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        )}
      </AsyncBoundary>
    </section>
  );
}
