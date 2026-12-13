/**
 * Artificial Intelligence page (R13.5).
 *
 * Admin-only view listing the AI alerts raised for medium/high-risk certificate
 * requests (R13.2). Each alert is rendered as a card showing a colored risk
 * badge (medium=amber, high=red), the human-readable explanation, the
 * contributing features rendered as readable key/value chips, the flagged
 * request id, and the creation timestamp.
 *
 * The page sits behind admin visibility in the sidebar (R17.1). It is reachable
 * by admins; because the backend endpoint is admin-only, a non-admin who
 * navigates here directly gets a 403, which the shared `AsyncBoundary` renders
 * as the error state (R17.4) — so the page degrades gracefully rather than
 * leaking data. Loading, error, and empty states are all handled.
 */
import { useCallback, useEffect, useState } from "react";
import { BrainCircuit, Hash, Clock } from "lucide-react";
import {
  listAiAlerts,
  type AiAlert,
  type AlertFeatures,
} from "../api/ai";
import type { ApiError } from "../api/client";
import { AsyncBoundary } from "../components/states";
import { RiskBadge } from "../components/RiskBadge";
import { formatDateTime } from "../lib/format";

/** Render a single feature value readably (numbers rounded, booleans as yes/no). */
function formatFeatureValue(value: AlertFeatures[string]): string {
  if (value === null) return "—";
  if (typeof value === "boolean") return value ? "yes" : "no";
  if (typeof value === "number") {
    return Number.isInteger(value) ? String(value) : value.toFixed(3);
  }
  return String(value);
}

/** Turn a snake_case feature key into a human-readable label. */
function humanizeFeatureKey(key: string): string {
  return key
    .replace(/[_-]+/g, " ")
    .replace(/\b\w/g, (c) => c.toUpperCase())
    .trim();
}

/** Readable key/value chips for an alert's contributing features (R13.2). */
function FeatureList({ features }: { features: AlertFeatures }) {
  const entries = Object.entries(features);
  if (entries.length === 0) {
    return (
      <p className="text-sm text-slate-500 dark:text-slate-400">
        No contributing features reported.
      </p>
    );
  }
  return (
    <dl
      data-testid="alert-features"
      className="flex flex-wrap gap-2"
    >
      {entries.map(([key, value]) => (
        <div
          key={key}
          className="inline-flex items-center gap-1.5 rounded-md border border-slate-200 bg-slate-50 px-2 py-1 text-xs dark:border-slate-700 dark:bg-slate-900/40"
        >
          <dt className="font-medium text-slate-600 dark:text-slate-300">
            {humanizeFeatureKey(key)}
          </dt>
          <dd className="font-mono text-slate-900 dark:text-slate-100">
            {formatFeatureValue(value)}
          </dd>
        </div>
      ))}
    </dl>
  );
}

/** A single AI alert card. */
function AlertCard({ alert }: { alert: AiAlert }) {
  return (
    <li
      data-testid="ai-alert"
      className="space-y-3 rounded-lg border border-slate-200 bg-white p-4 shadow-sm dark:border-slate-700 dark:bg-slate-800"
    >
      <div className="flex items-start justify-between gap-3">
        <div className="flex items-center gap-2">
          <RiskBadge level={alert.risk_level} />
          <span className="inline-flex items-center gap-1 text-xs text-slate-500 dark:text-slate-400">
            <Hash className="h-3.5 w-3.5" aria-hidden="true" />
            request {alert.request_id}
          </span>
        </div>
        <time className="inline-flex items-center gap-1 whitespace-nowrap text-xs text-slate-500 dark:text-slate-400">
          <Clock className="h-3.5 w-3.5" aria-hidden="true" />
          {formatDateTime(alert.created_at)}
        </time>
      </div>

      <p className="text-sm text-slate-700 dark:text-slate-300">
        {alert.explanation}
      </p>

      <div>
        <h3 className="mb-1.5 text-xs font-semibold uppercase tracking-wide text-slate-500 dark:text-slate-400">
          Contributing features
        </h3>
        <FeatureList features={alert.features} />
      </div>
    </li>
  );
}

export default function ArtificialIntelligencePage() {
  const [alerts, setAlerts] = useState<AiAlert[]>([]);
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState<string | null>(null);

  const load = useCallback(async () => {
    setLoading(true);
    setError(null);
    try {
      setAlerts(await listAiAlerts());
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
      <header className="flex items-start gap-3">
        <BrainCircuit
          className="mt-0.5 h-6 w-6 shrink-0 text-indigo-600 dark:text-indigo-400"
          aria-hidden="true"
        />
        <div>
          <h2 className="text-xl font-semibold text-slate-900 dark:text-slate-100">
            Artificial Intelligence
          </h2>
          <p className="mt-1 text-sm text-slate-600 dark:text-slate-400">
            Alerts raised by the anomaly-detection model for certificate
            requests it scored as medium or high risk.
          </p>
        </div>
      </header>

      <AsyncBoundary loading={loading} error={error} onRetry={load}>
        {alerts.length === 0 ? (
          <p
            data-testid="ai-empty"
            className="rounded-lg border border-dashed border-slate-300 p-6 text-center text-slate-600 dark:border-slate-600 dark:text-slate-400"
          >
            No AI alerts yet. Flagged certificate requests will appear here.
          </p>
        ) : (
          <ol className="space-y-3">
            {alerts.map((alert) => (
              <AlertCard key={alert.id} alert={alert} />
            ))}
          </ol>
        )}
      </AsyncBoundary>
    </section>
  );
}
