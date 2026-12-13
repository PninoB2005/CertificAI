/**
 * User dashboard (R15).
 *
 * Renders a personal overview for a regular user:
 *  - Stat cards: total certificates, valid certificates, and documents signed
 *    (R15.1).
 *  - Quick-action buttons that navigate to Sign Document and Verify Signature
 *    (R15.3).
 *  - A list of the user's latest verifications (R15.1).
 *  - A recent-activity feed scoped to the user's own events (R15.2).
 *
 * Data comes from `GET /api/dashboard/me` via the centralized
 * `getUserDashboard()` helper, which scopes every field to the caller. Loading,
 * error, and empty states are handled through the shared `AsyncBoundary`
 * (R17.4).
 */
import { useCallback, useEffect, useState } from "react";
import { Link } from "react-router-dom";
import { FileBadge, ShieldCheck, PenLine, SearchCheck } from "lucide-react";
import {
  getUserDashboard,
  type UserDashboard as UserDashboardData,
} from "../../api/dashboard";
import type { ApiError } from "../../api/client";
import { AsyncBoundary } from "../../components/states";
import { formatDateTime } from "../../lib/format";
import { ActivityFeed, StatCard } from "./parts";

export default function UserDashboard() {
  const [data, setData] = useState<UserDashboardData | null>(null);
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState<string | null>(null);

  const load = useCallback(async () => {
    setLoading(true);
    setError(null);
    try {
      setData(await getUserDashboard());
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
      <header>
        <h2 className="text-xl font-semibold text-slate-900 dark:text-slate-100">
          Dashboard
        </h2>
        <p className="mt-1 text-sm text-slate-600 dark:text-slate-400">
          Your certificates, recent activity, and quick actions.
        </p>
      </header>

      {/* Quick actions (R15.3) — always available, independent of the fetch. */}
      <div data-testid="quick-actions" className="flex flex-wrap gap-3">
        <Link
          to="/sign"
          data-testid="quick-action-sign"
          className="inline-flex items-center gap-2 rounded-md bg-indigo-600 px-4 py-2 text-sm font-medium text-white hover:bg-indigo-500"
        >
          <PenLine className="h-4 w-4" aria-hidden="true" />
          Sign a document
        </Link>
        <Link
          to="/verify"
          data-testid="quick-action-verify"
          className="inline-flex items-center gap-2 rounded-md border border-slate-300 bg-white px-4 py-2 text-sm font-medium text-slate-700 hover:bg-slate-50 dark:border-slate-600 dark:bg-slate-800 dark:text-slate-200 dark:hover:bg-slate-700"
        >
          <SearchCheck className="h-4 w-4" aria-hidden="true" />
          Verify a signature
        </Link>
      </div>

      <AsyncBoundary loading={loading} error={error} onRetry={load}>
        {data && (
          <>
            {/* Stat cards (R15.1) */}
            <div
              data-testid="user-stat-cards"
              className="grid grid-cols-1 gap-4 sm:grid-cols-3"
            >
              <StatCard
                testId="stat-my-certificates"
                label="My certificates"
                value={data.certificates.length}
                icon={FileBadge}
              />
              <StatCard
                testId="stat-valid-certificates"
                label="Valid certificates"
                value={data.valid_certificates}
                icon={ShieldCheck}
              />
              <StatCard
                testId="stat-documents-signed"
                label="Documents signed"
                value={data.documents_signed}
                icon={PenLine}
              />
            </div>

            {/* Latest verifications (R15.1) */}
            <section
              data-testid="latest-verifications"
              className="rounded-lg border border-slate-200 bg-white p-4 shadow-sm dark:border-slate-700 dark:bg-slate-800"
            >
              <h3 className="mb-3 flex items-center gap-2 text-sm font-semibold text-slate-700 dark:text-slate-300">
                <SearchCheck className="h-4 w-4" aria-hidden="true" />
                Latest verifications
              </h3>
              {data.latest_verifications.length === 0 ? (
                <p className="text-sm text-slate-500 dark:text-slate-400">
                  You haven&apos;t verified any signatures yet.
                </p>
              ) : (
                <ol className="divide-y divide-slate-100 dark:divide-slate-700/60">
                  {data.latest_verifications.map((verification) => (
                    <li
                      key={verification.id}
                      data-testid="verification-item"
                      className="flex items-start justify-between gap-3 py-2.5"
                    >
                      <div className="min-w-0">
                        <p className="text-sm font-medium text-slate-800 dark:text-slate-200">
                          {verification.overall_label || "—"}
                        </p>
                        {verification.document_name && (
                          <p className="truncate text-xs text-slate-500 dark:text-slate-400">
                            {verification.document_name}
                          </p>
                        )}
                      </div>
                      <div className="flex shrink-0 flex-col items-end gap-1">
                        <span
                          className={`inline-flex items-center rounded-full px-2 py-0.5 text-xs font-medium ${
                            verification.signature_valid
                              ? "bg-green-100 text-green-800 dark:bg-green-900/40 dark:text-green-300"
                              : "bg-red-100 text-red-800 dark:bg-red-900/40 dark:text-red-300"
                          }`}
                        >
                          {verification.signature_valid
                            ? "Signature valid"
                            : "Signature invalid"}
                        </span>
                        <time className="whitespace-nowrap text-xs text-slate-400">
                          {formatDateTime(verification.created_at)}
                        </time>
                      </div>
                    </li>
                  ))}
                </ol>
              )}
            </section>

            {/* Scoped recent-activity feed (R15.2) */}
            <ActivityFeed
              entries={data.recent_activity}
              title="Your recent activity"
            />
          </>
        )}
      </AsyncBoundary>
    </section>
  );
}
