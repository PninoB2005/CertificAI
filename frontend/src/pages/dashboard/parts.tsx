/**
 * Shared presentational pieces for the dashboards (R14, R15).
 *
 * Kept separate from the page bodies so the admin and user dashboards share one
 * consistent stat card, activity feed, and chart container, and so the pieces
 * stay small and individually testable. These are pure/presentational: they take
 * already-fetched, already-normalized data (from `src/api/dashboard.ts`).
 */
import type { ReactNode } from "react";
import type { LucideIcon } from "lucide-react";
import { Activity } from "lucide-react";
import type { ActivityEntry } from "../../api/dashboard";
import { formatDateTime } from "../../lib/format";

/**
 * A single headline stat card (R14.1, R15.1).
 *
 * Renders a label, a large value, and an icon. Carries a `data-testid` keyed by
 * the provided `testId` so tests can assert each count renders.
 */
export function StatCard({
  label,
  value,
  icon: Icon,
  testId,
}: {
  label: string;
  value: number;
  icon: LucideIcon;
  testId: string;
}) {
  return (
    <div
      data-testid={testId}
      className="flex items-center gap-4 rounded-lg border border-slate-200 bg-white p-4 shadow-sm dark:border-slate-700 dark:bg-slate-800"
    >
      <span className="flex h-10 w-10 shrink-0 items-center justify-center rounded-md bg-indigo-50 text-indigo-600 dark:bg-indigo-900/40 dark:text-indigo-300">
        <Icon className="h-5 w-5" aria-hidden="true" />
      </span>
      <div className="min-w-0">
        <p className="truncate text-xs font-medium uppercase tracking-wide text-slate-500 dark:text-slate-400">
          {label}
        </p>
        <p className="text-2xl font-semibold text-slate-900 dark:text-slate-100">
          {value}
        </p>
      </div>
    </div>
  );
}

/** A titled container around a chart (R14.2). Keeps chart cards uniform. */
export function ChartCard({
  title,
  testId,
  children,
}: {
  title: string;
  testId: string;
  children: ReactNode;
}) {
  return (
    <div
      data-testid={testId}
      className="rounded-lg border border-slate-200 bg-white p-4 shadow-sm dark:border-slate-700 dark:bg-slate-800"
    >
      <h3 className="mb-3 text-sm font-semibold text-slate-700 dark:text-slate-300">
        {title}
      </h3>
      <div className="h-56 w-full">{children}</div>
    </div>
  );
}

/** Colored chip for an audit result (`success` green, anything else red/slate). */
function ResultChip({ result }: { result: string }) {
  const normalized = result.toLowerCase();
  const style =
    normalized === "success"
      ? "bg-green-100 text-green-800 dark:bg-green-900/40 dark:text-green-300"
      : normalized === "failure" || normalized === "error"
        ? "bg-red-100 text-red-800 dark:bg-red-900/40 dark:text-red-300"
        : "bg-slate-100 text-slate-700 dark:bg-slate-700/40 dark:text-slate-300";
  return (
    <span
      className={`inline-flex items-center rounded-full px-2 py-0.5 text-xs font-medium ${style}`}
    >
      {result || "—"}
    </span>
  );
}

/** Humanize a snake_case event type (e.g. `document_signed` -> `Document Signed`). */
function humanizeEvent(eventType: string): string {
  return eventType
    .replace(/[_-]+/g, " ")
    .replace(/\b\w/g, (c) => c.toUpperCase())
    .trim();
}

/**
 * Recent-activity feed sourced from audit logs (R14.3, R15.2).
 *
 * Renders each entry with its humanized event type, description, result chip,
 * and timestamp. Shows an empty-state line when there is nothing to show.
 */
export function ActivityFeed({
  entries,
  title = "Recent activity",
  testId = "activity-feed",
}: {
  entries: ActivityEntry[];
  title?: string;
  testId?: string;
}) {
  return (
    <section
      data-testid={testId}
      className="rounded-lg border border-slate-200 bg-white p-4 shadow-sm dark:border-slate-700 dark:bg-slate-800"
    >
      <h3 className="mb-3 flex items-center gap-2 text-sm font-semibold text-slate-700 dark:text-slate-300">
        <Activity className="h-4 w-4" aria-hidden="true" />
        {title}
      </h3>
      {entries.length === 0 ? (
        <p
          data-testid="activity-empty"
          className="text-sm text-slate-500 dark:text-slate-400"
        >
          No recent activity.
        </p>
      ) : (
        <ol className="divide-y divide-slate-100 dark:divide-slate-700/60">
          {entries.map((entry) => (
            <li
              key={entry.id}
              data-testid="activity-item"
              className="flex items-start justify-between gap-3 py-2.5"
            >
              <div className="min-w-0">
                <p className="text-sm font-medium text-slate-800 dark:text-slate-200">
                  {humanizeEvent(entry.event_type)}
                </p>
                <p className="truncate text-xs text-slate-500 dark:text-slate-400">
                  {entry.description}
                </p>
              </div>
              <div className="flex shrink-0 flex-col items-end gap-1">
                <ResultChip result={entry.result} />
                <time className="whitespace-nowrap text-xs text-slate-400">
                  {formatDateTime(entry.created_at)}
                </time>
              </div>
            </li>
          ))}
        </ol>
      )}
    </section>
  );
}
