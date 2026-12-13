/**
 * Audit-log API module and domain types (R16.3).
 *
 * The single centralized surface over the admin-only endpoint `GET /api/audit`,
 * which the Administration page uses to list security-relevant events. The
 * backend route (`backend/app/routers/audit.py`) returns a bare array of
 * entries, most recent first, gated by `require_admin` (a non-admin receives
 * 403). The shape mirrors `AuditEntryRead` (`backend/app/schemas/audit.py`):
 *
 *   id          number        entry id
 *   user_id     number | null related user (null for system/anonymous events)
 *   event_type  string        event kind (e.g. `login`, `document_signed`)
 *   description string        human-readable description
 *   result      string        operation result (e.g. `success` | `failure`)
 *   created_at  string        ISO-8601 timestamp
 *
 * A `{ items: [...] }` envelope is also tolerated in case the backend paginates
 * later. The response is normalized so the page always receives well-formed
 * {@link AuditEntry}[].
 */
import { api } from "./client";

/** A single audit-log entry as returned to an administrator (R16.2, R16.3). */
export interface AuditEntry {
  id: number;
  user_id: number | null;
  event_type: string;
  description: string;
  result: string;
  created_at: string;
}

function unwrap(data: unknown): unknown[] {
  if (Array.isArray(data)) return data;
  if (data && typeof data === "object") {
    const obj = data as Record<string, unknown>;
    if (Array.isArray(obj.items)) return obj.items;
    if (Array.isArray(obj.entries)) return obj.entries;
  }
  return [];
}

function normalize(raw: unknown): AuditEntry {
  const obj = (raw ?? {}) as Record<string, unknown>;
  const userId = obj.user_id ?? obj.userId;
  return {
    id: Number(obj.id ?? 0),
    user_id: userId == null ? null : Number(userId),
    event_type: typeof obj.event_type === "string" ? obj.event_type : "",
    description: typeof obj.description === "string" ? obj.description : "",
    result: typeof obj.result === "string" ? obj.result : "",
    created_at: typeof obj.created_at === "string" ? obj.created_at : "",
  };
}

/**
 * List audit-log entries for the Administration page (R16.3).
 *
 * Admin-only on the backend; a non-admin receives 403, surfaced as an
 * `ApiError` for the page's error state. Supports the backend's bounded
 * pagination (`limit`/`offset`), defaulting to the most recent 100 entries.
 */
export async function listAuditEntries(params?: {
  limit?: number;
  offset?: number;
}): Promise<AuditEntry[]> {
  const { data } = await api.get<unknown>("/audit", { params });
  return unwrap(data).map(normalize);
}
