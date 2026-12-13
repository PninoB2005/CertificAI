/**
 * Colored AI risk-level badge (R13.5).
 *
 * Renders an AI alert's risk level with a consistent color per level, matching
 * the sibling {@link StatusBadge}: amber for `medium`, red for `high`, and a
 * neutral slate for `low` (persisted alerts are only ever medium/high per
 * R13.2, but `low` is handled for completeness). Carries a `data-testid` and
 * readable text so tests can assert both the label and the level.
 */
import type { RiskLevel } from "../api/ai";

const RISK_STYLES: Record<RiskLevel, string> = {
  low:
    "bg-slate-100 text-slate-700 ring-slate-500/20 dark:bg-slate-700/40 dark:text-slate-300",
  medium:
    "bg-amber-100 text-amber-800 ring-amber-600/20 dark:bg-amber-900/40 dark:text-amber-300",
  high:
    "bg-red-100 text-red-800 ring-red-600/20 dark:bg-red-900/40 dark:text-red-300",
};

const RISK_LABELS: Record<RiskLevel, string> = {
  low: "Low",
  medium: "Medium",
  high: "High",
};

export function RiskBadge({ level }: { level: RiskLevel }) {
  const style = RISK_STYLES[level] ?? RISK_STYLES.low;
  const label = RISK_LABELS[level] ?? level;
  return (
    <span
      data-testid={`risk-badge-${level}`}
      data-level={level}
      className={`inline-flex items-center rounded-full px-2.5 py-0.5 text-xs font-medium ring-1 ring-inset ${style}`}
    >
      {label}
    </span>
  );
}
