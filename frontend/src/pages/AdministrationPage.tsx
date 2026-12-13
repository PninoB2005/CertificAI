/**
 * Administration page (admin-only, R16.3).
 *
 * The admin control panel, reached from the admin-only sidebar entry and gated
 * by `RequireAdmin` in the router (defense in depth atop the hidden nav item).
 * It presents three tabbed sections, each backed by its centralized API module:
 *  - Certificates: every user's certificates (`GET /api/certificates`, which an
 *    admin sees platform-wide, R7.4).
 *  - Audit logs: the queryable audit trail (`GET /api/audit`) showing the
 *    related user, event type, timestamp, description, and result (R16.2/R16.3).
 *  - AI alerts: the medium/high-risk alerts (`GET /api/ai/alerts`, R13.5).
 *
 * Each section fetches lazily the first time it is opened and renders through
 * the shared `AsyncBoundary` (loading/error, R17.4). Because every endpoint is
 * admin-only, a non-admin who somehow reaches a section sees the 403 error
 * state rather than any data.
 */
import { useCallback, useEffect, useState } from "react";
import { FileBadge, ScrollText, BrainCircuit } from "lucide-react";
import {
  listCertificates,
  type Certificate,
} from "../api/certificates";
import { listAuditEntries, type AuditEntry } from "../api/audit";
import { listAiAlerts, type AiAlert } from "../api/ai";
import type { ApiError } from "../api/client";
import { AsyncBoundary } from "../components/states";
import { StatusBadge } from "../components/StatusBadge";
import { RiskBadge } from "../components/RiskBadge";
import { commonName, formatDate, formatDateTime } from "../lib/format";

type TabId = "certificates" | "audit" | "alerts";

interface TabDef {
  id: TabId;
  label: string;
  icon: typeof FileBadge;
}

const TABS: TabDef[] = [
  { id: "certificates", label: "Certificates", icon: FileBadge },
  { id: "audit", label: "Audit logs", icon: ScrollText },
  { id: "alerts", label: "AI alerts", icon: BrainCircuit },
];

/** Shared table shell so the three sections look consistent. */
function TableShell({
  headings,
  children,
  emptyLabel,
  isEmpty,
  testId,
}: {
  headings: string[];
  children: React.ReactNode;
  emptyLabel: string;
  isEmpty: boolean;
  testId: string;
}) {
  if (isEmpty) {
    return (
      <p
        data-testid={`${testId}-empty`}
        className="rounded-lg border border-dashed border-slate-300 p-6 text-center text-slate-600 dark:border-slate-600 dark:text-slate-400"
      >
        {emptyLabel}
      </p>
    );
  }
  return (
    <div className="overflow-x-auto rounded-lg border border-slate-200 bg-white shadow-sm dark:border-slate-700 dark:bg-slate-800">
      <table
        data-testid={testId}
        className="min-w-full divide-y divide-slate-200 dark:divide-slate-700"
      >
        <thead className="bg-slate-50 dark:bg-slate-900/40">
          <tr>
            {headings.map((heading) => (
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
          {children}
        </tbody>
      </table>
    </div>
  );
}

/** Certificates section: every user's certificates (R7.4). */
function CertificatesSection() {
  const [rows, setRows] = useState<Certificate[]>([]);
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState<string | null>(null);

  const load = useCallback(async () => {
    setLoading(true);
    setError(null);
    try {
      setRows(await listCertificates());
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
    <AsyncBoundary loading={loading} error={error} onRetry={load}>
      <TableShell
        testId="admin-certificates"
        isEmpty={rows.length === 0}
        emptyLabel="No certificates have been issued yet."
        headings={["Holder", "Serial", "Issuer", "Issued", "Expires", "Status"]}
      >
        {rows.map((cert) => (
          <tr key={cert.id} className="hover:bg-slate-50 dark:hover:bg-slate-700/30">
            <td className="px-4 py-3 text-sm text-slate-900 dark:text-slate-100">
              {cert.holder_name ?? commonName(cert.subject)}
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
            <td className="px-4 py-3">
              <StatusBadge status={cert.status} />
            </td>
          </tr>
        ))}
      </TableShell>
    </AsyncBoundary>
  );
}

/** Colored chip for an audit result. */
function ResultChip({ result }: { result: string }) {
  const normalized = result.toLowerCase();
  const style =
    normalized === "success"
      ? "bg-green-100 text-green-800 dark:bg-green-900/40 dark:text-green-300"
      : normalized === "failure" || normalized === "error"
        ? "bg-red-100 text-red-800 dark:bg-red-900/40 dark:text-red-300"
        : "bg-slate-100 text-slate-700 dark:bg-slate-700/40 dark:text-slate-300";
  return (
    <span className={`inline-flex items-center rounded-full px-2 py-0.5 text-xs font-medium ${style}`}>
      {result || "—"}
    </span>
  );
}

/** Audit-logs section: the queryable audit trail (R16.2, R16.3). */
function AuditSection() {
  const [rows, setRows] = useState<AuditEntry[]>([]);
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState<string | null>(null);

  const load = useCallback(async () => {
    setLoading(true);
    setError(null);
    try {
      setRows(await listAuditEntries());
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
    <AsyncBoundary loading={loading} error={error} onRetry={load}>
      <TableShell
        testId="admin-audit"
        isEmpty={rows.length === 0}
        emptyLabel="No audit entries recorded yet."
        headings={["User", "Event type", "Timestamp", "Description", "Result"]}
      >
        {rows.map((entry) => (
          <tr
            key={entry.id}
            data-testid="audit-row"
            className="hover:bg-slate-50 dark:hover:bg-slate-700/30"
          >
            <td className="px-4 py-3 text-sm text-slate-600 dark:text-slate-400">
              {entry.user_id == null ? "system" : `#${entry.user_id}`}
            </td>
            <td className="px-4 py-3 font-mono text-xs text-slate-700 dark:text-slate-300">
              {entry.event_type}
            </td>
            <td className="px-4 py-3 text-sm text-slate-600 dark:text-slate-400">
              {formatDateTime(entry.created_at)}
            </td>
            <td className="px-4 py-3 text-sm text-slate-600 dark:text-slate-400">
              {entry.description}
            </td>
            <td className="px-4 py-3">
              <ResultChip result={entry.result} />
            </td>
          </tr>
        ))}
      </TableShell>
    </AsyncBoundary>
  );
}

/** AI-alerts section: medium/high-risk alerts (R13.5). */
function AlertsSection() {
  const [rows, setRows] = useState<AiAlert[]>([]);
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState<string | null>(null);

  const load = useCallback(async () => {
    setLoading(true);
    setError(null);
    try {
      setRows(await listAiAlerts());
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
    <AsyncBoundary loading={loading} error={error} onRetry={load}>
      <TableShell
        testId="admin-alerts"
        isEmpty={rows.length === 0}
        emptyLabel="No AI alerts raised yet."
        headings={["Risk", "Request", "Explanation", "Raised"]}
      >
        {rows.map((alert) => (
          <tr key={alert.id} className="hover:bg-slate-50 dark:hover:bg-slate-700/30">
            <td className="px-4 py-3">
              <RiskBadge level={alert.risk_level} />
            </td>
            <td className="px-4 py-3 font-mono text-xs text-slate-600 dark:text-slate-400">
              #{alert.request_id}
            </td>
            <td className="px-4 py-3 text-sm text-slate-600 dark:text-slate-400">
              {alert.explanation}
            </td>
            <td className="px-4 py-3 text-sm text-slate-600 dark:text-slate-400">
              {formatDateTime(alert.created_at)}
            </td>
          </tr>
        ))}
      </TableShell>
    </AsyncBoundary>
  );
}

export default function AdministrationPage() {
  const [active, setActive] = useState<TabId>("certificates");

  return (
    <section className="space-y-6">
      <header>
        <h2 className="text-xl font-semibold text-slate-900 dark:text-slate-100">
          Administration
        </h2>
        <p className="mt-1 text-sm text-slate-600 dark:text-slate-400">
          Platform-wide certificates, the audit trail, and AI risk alerts.
        </p>
      </header>

      <div
        role="tablist"
        aria-label="Administration sections"
        className="flex gap-1 border-b border-slate-200 dark:border-slate-700"
      >
        {TABS.map((tab) => {
          const Icon = tab.icon;
          const isActive = tab.id === active;
          return (
            <button
              key={tab.id}
              type="button"
              role="tab"
              aria-selected={isActive}
              data-testid={`admin-tab-${tab.id}`}
              onClick={() => setActive(tab.id)}
              className={`-mb-px inline-flex items-center gap-2 border-b-2 px-4 py-2 text-sm font-medium ${
                isActive
                  ? "border-indigo-600 text-indigo-600 dark:border-indigo-400 dark:text-indigo-400"
                  : "border-transparent text-slate-500 hover:text-slate-700 dark:text-slate-400 dark:hover:text-slate-200"
              }`}
            >
              <Icon className="h-4 w-4" aria-hidden="true" />
              {tab.label}
            </button>
          );
        })}
      </div>

      <div role="tabpanel">
        {active === "certificates" && <CertificatesSection />}
        {active === "audit" && <AuditSection />}
        {active === "alerts" && <AlertsSection />}
      </div>
    </section>
  );
}
