/**
 * Small, pure formatting helpers shared by the certificate pages.
 *
 * Kept framework-free so they are trivially unit-testable and reusable across
 * the list, detail, and history views.
 */

/** Format an ISO timestamp as a human-readable local date-time, or "—" if absent. */
export function formatDateTime(iso: string | null | undefined): string {
  if (!iso) return "—";
  const date = new Date(iso);
  if (Number.isNaN(date.getTime())) return iso;
  return date.toLocaleString(undefined, {
    year: "numeric",
    month: "short",
    day: "2-digit",
    hour: "2-digit",
    minute: "2-digit",
  });
}

/** Format an ISO timestamp as a date only (no time), or "—" if absent. */
export function formatDate(iso: string | null | undefined): string {
  if (!iso) return "—";
  const date = new Date(iso);
  if (Number.isNaN(date.getTime())) return iso;
  return date.toLocaleDateString(undefined, {
    year: "numeric",
    month: "short",
    day: "2-digit",
  });
}

/**
 * Extract the common name (CN) from an X.509 distinguished-name string.
 *
 * Subjects look like `CN=Ada Lovelace,O=CertificAI,C=CO`. Returns the CN value
 * when present, otherwise the whole string so the caller always has something
 * to show.
 */
export function commonName(distinguishedName: string): string {
  const match = /CN=([^,/]+)/i.exec(distinguishedName);
  return match ? match[1].trim() : distinguishedName;
}
