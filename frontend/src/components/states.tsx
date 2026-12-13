/**
 * Shared loading and error state components (R17.4).
 *
 * Pages render these while an async operation is in progress or after it
 * fails, so the shell has one consistent, testable representation of both
 * states. Each carries a `role`/`data-testid` so tests can assert presence.
 */
import type { ReactNode } from "react";
import { Loader2, AlertTriangle } from "lucide-react";

/** Spinner + label shown while an async operation is in progress (R17.4). */
export function LoadingState({ label = "Loading…" }: { label?: string }) {
  return (
    <div
      role="status"
      aria-live="polite"
      data-testid="loading-state"
      className="flex items-center gap-2 text-slate-600 dark:text-slate-300"
    >
      <Loader2 className="h-4 w-4 animate-spin" aria-hidden="true" />
      <span>{label}</span>
    </div>
  );
}

/** Error banner shown when an async operation fails (R17.4). */
export function ErrorState({
  message,
  onRetry,
}: {
  message: string;
  onRetry?: () => void;
}) {
  return (
    <div
      role="alert"
      data-testid="error-state"
      className="flex items-start gap-2 rounded-md border border-red-300 bg-red-50 p-3 text-red-800 dark:border-red-800 dark:bg-red-950 dark:text-red-200"
    >
      <AlertTriangle className="mt-0.5 h-4 w-4 shrink-0" aria-hidden="true" />
      <div className="flex-1">
        <p>{message}</p>
        {onRetry && (
          <button
            type="button"
            onClick={onRetry}
            className="mt-2 text-sm font-medium underline"
          >
            Try again
          </button>
        )}
      </div>
    </div>
  );
}

/**
 * Convenience wrapper that renders loading, then error, then content.
 * Keeps async-driven pages consistent and shrinks the per-page boilerplate.
 */
export function AsyncBoundary({
  loading,
  error,
  onRetry,
  children,
}: {
  loading: boolean;
  error: string | null;
  onRetry?: () => void;
  children: ReactNode;
}) {
  if (loading) return <LoadingState />;
  if (error) return <ErrorState message={error} onRetry={onRetry} />;
  return <>{children}</>;
}
