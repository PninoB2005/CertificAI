/**
 * Colored certificate-status badge (R7.1).
 *
 * Renders one of the three certificate states (`valid` | `expired` |
 * `revoked`) with a consistent color per state: green for valid, amber for
 * expired, red for revoked. The badge carries a `data-testid` and readable text
 * so tests can assert both the label and the state class.
 */
import type { CertificateStatus } from "../api/certificates";

const STATUS_STYLES: Record<CertificateStatus, string> = {
  valid:
    "bg-green-100 text-green-800 ring-green-600/20 dark:bg-green-900/40 dark:text-green-300",
  expired:
    "bg-amber-100 text-amber-800 ring-amber-600/20 dark:bg-amber-900/40 dark:text-amber-300",
  revoked:
    "bg-red-100 text-red-800 ring-red-600/20 dark:bg-red-900/40 dark:text-red-300",
};

const STATUS_LABELS: Record<CertificateStatus, string> = {
  valid: "Valid",
  expired: "Expired",
  revoked: "Revoked",
};

export function StatusBadge({ status }: { status: CertificateStatus }) {
  return (
    <span
      data-testid={`status-badge-${status}`}
      className={`inline-flex items-center rounded-full px-2.5 py-0.5 text-xs font-medium ring-1 ring-inset ${STATUS_STYLES[status]}`}
    >
      {STATUS_LABELS[status]}
    </span>
  );
}
