/**
 * Certificate History page (R9.1).
 *
 * Lists the caller's certificate-related events (requested / issued / revoked)
 * with timestamps in reverse chronological order. The backend returns the
 * events already ordered newest-first; the page renders them as a timeline with
 * an icon and color per event type.
 */
import { useCallback, useEffect, useState } from "react";
import { FilePlus2, FileBadge, ShieldOff, type LucideIcon } from "lucide-react";
import {
  getHistory,
  type CertificateEvent,
} from "../../api/certificates";
import type { ApiError } from "../../api/client";
import { AsyncBoundary } from "../../components/states";
import { formatDateTime } from "../../lib/format";

interface EventStyle {
  icon: LucideIcon;
  label: string;
  tone: string;
}

const EVENT_STYLES: Record<CertificateEvent["event_type"], EventStyle> = {
  certificate_requested: {
    icon: FilePlus2,
    label: "Requested",
    tone: "text-slate-600 dark:text-slate-300",
  },
  certificate_issued: {
    icon: FileBadge,
    label: "Issued",
    tone: "text-green-600 dark:text-green-400",
  },
  certificate_revoked: {
    icon: ShieldOff,
    label: "Revoked",
    tone: "text-red-600 dark:text-red-400",
  },
};

export default function HistoryPage() {
  const [events, setEvents] = useState<CertificateEvent[]>([]);
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState<string | null>(null);

  const load = useCallback(async () => {
    setLoading(true);
    setError(null);
    try {
      setEvents(await getHistory());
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
          History
        </h2>
        <p className="mt-1 text-sm text-slate-600 dark:text-slate-400">
          Your certificate activity, most recent first.
        </p>
      </header>

      <AsyncBoundary loading={loading} error={error} onRetry={load}>
        {events.length === 0 ? (
          <p className="rounded-lg border border-dashed border-slate-300 p-6 text-center text-slate-600 dark:border-slate-600 dark:text-slate-400">
            No certificate activity yet.
          </p>
        ) : (
          <ol className="space-y-3">
            {events.map((event, index) => {
              const style =
                EVENT_STYLES[event.event_type] ?? EVENT_STYLES.certificate_requested;
              const Icon = style.icon;
              return (
                <li
                  key={`${event.event_type}-${event.timestamp}-${index}`}
                  className="flex items-start gap-3 rounded-lg border border-slate-200 bg-white p-4 shadow-sm dark:border-slate-700 dark:bg-slate-800"
                >
                  <Icon
                    className={`mt-0.5 h-5 w-5 shrink-0 ${style.tone}`}
                    aria-hidden="true"
                  />
                  <div className="min-w-0 flex-1">
                    <div className="flex items-center justify-between gap-2">
                      <span className={`text-sm font-semibold ${style.tone}`}>
                        {style.label}
                      </span>
                      <time className="text-xs text-slate-500 dark:text-slate-400">
                        {formatDateTime(event.timestamp)}
                      </time>
                    </div>
                    <p className="mt-1 text-sm text-slate-700 dark:text-slate-300">
                      {event.description}
                    </p>
                  </div>
                </li>
              );
            })}
          </ol>
        )}
      </AsyncBoundary>
    </section>
  );
}
