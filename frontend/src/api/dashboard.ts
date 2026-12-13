/**
 * Dashboard API module and domain types (R14, R15).
 *
 * This is the single centralized surface over the two dashboard endpoints —
 * `GET /api/dashboard/admin` (admin, R14) and `GET /api/dashboard/me`
 * (any authenticated user, R15). Centralizing the calls here means reconciling
 * the final backend contract (backend task 29, running in parallel) is a
 * ONE-FILE change: the Dashboard page consumes only {@link getAdminDashboard} /
 * {@link getUserDashboard} and the exported types, and never hard-codes a path
 * or JSON key. Every field is read through a tolerant normalizer so that a late
 * tweak to the backend envelope (snake_case key spelling, bare array vs.
 * `{ items: [] }`, number as string) does not break the page.
 *
 * Both calls go through the shared `api` instance, which attaches the JWT and
 * normalizes failures to `ApiError` (so a non-admin hitting the admin endpoint
 * gets a 403 surfaced as the page error state).
 *
 * ── Assumed backend contract (to reconcile with backend task 29) ─────────────
 *
 *   GET /api/dashboard/admin   auth: admin only (require_admin); 403 otherwise.
 *     -> 200 JSON object:
 *        {
 *          counts: {
 *            total_users, certificates_issued, valid_certificates,
 *            expired_certificates, revoked_certificates, documents_signed,
 *            documents_verified, security_alerts           // all numbers
 *          },
 *          charts: {
 *            issuance_over_time: [{ date, count }],         // R14.2
 *            distribution_by_status: [{ status, count }],   // R14.2
 *            signing_activity:   [{ date, count }],         // R14.2
 *            ai_alerts:          [{ date, count }]          // R14.2
 *          },
 *          recent_activity: [{ id, event_type, description, result,
 *                              created_at, user_id }]        // R14.3, from audit
 *        }
 *
 *   GET /api/dashboard/me      auth: any authenticated user.
 *     -> 200 JSON object:
 *        {
 *          certificates: [Certificate],                     // R15.1 (public view)
 *          valid_certificates: number,                      // R15.1
 *          documents_signed: number,                        // R15.1
 *          latest_verifications: [{ id, overall_label,
 *                                   signature_valid, created_at,
 *                                   document_name? }],       // R15.1
 *          recent_activity: [ActivityEntry]                 // R15.2 (scoped)
 *        }
 *
 *   Tolerances applied by the normalizers below:
 *     • counts: each count accepts either `snake_case` key or a couple of
 *       common aliases (e.g. `security_alerts` | `alerts` | `ai_alerts`);
 *       missing/invalid -> 0.
 *     • chart series: accepts a bare array, `{ points: [] }`, or `{ items: [] }`;
 *       each point's label key accepts `date` | `label` | `status` | `name`
 *       and its value key accepts `count` | `value` | `total`.
 *     • recent_activity: accepts `recent_activity` | `activity` | `audit`
 *       as a bare array or `{ items: [] }`; each entry mirrors the audit row
 *       (`event_type`, `description`, `result`, `created_at`, `user_id`).
 * ─────────────────────────────────────────────────────────────────────────
 */
import { api } from "./client";
import type { Certificate } from "./certificates";

// ---------------------------------------------------------------------------
// Shared shapes
// ---------------------------------------------------------------------------

/**
 * A single recent-activity entry, sourced from the audit log (R14.3, R15.2).
 *
 * Mirrors the `audit_logs` row the Administration page also renders: who
 * (`user_id`, nullable for system events), what (`event_type`), when
 * (`created_at`), a human description, and the operation result.
 */
export interface ActivityEntry {
  id: number;
  user_id: number | null;
  event_type: string;
  description: string;
  result: string;
  created_at: string;
}

/** A single `{ label, value }` point used by every dashboard chart (R14.2). */
export interface ChartPoint {
  /** X-axis label: a date bucket, or a status/category name. */
  label: string;
  /** Y-axis value: a non-negative count. */
  value: number;
}

// ---------------------------------------------------------------------------
// Admin dashboard (R14)
// ---------------------------------------------------------------------------

/** The eight headline counts on the admin dashboard (R14.1). */
export interface AdminCounts {
  total_users: number;
  certificates_issued: number;
  valid_certificates: number;
  expired_certificates: number;
  revoked_certificates: number;
  documents_signed: number;
  documents_verified: number;
  security_alerts: number;
}

/** The four chart series on the admin dashboard (R14.2). */
export interface AdminCharts {
  /** Certificate issuance over time. */
  issuance_over_time: ChartPoint[];
  /** Certificate distribution by status (valid / expired / revoked). */
  distribution_by_status: ChartPoint[];
  /** Digital-signing activity over time. */
  signing_activity: ChartPoint[];
  /** AI-generated alerts over time. */
  ai_alerts: ChartPoint[];
}

/** The full admin dashboard payload (R14). */
export interface AdminDashboard {
  counts: AdminCounts;
  charts: AdminCharts;
  recent_activity: ActivityEntry[];
}

// ---------------------------------------------------------------------------
// User dashboard (R15)
// ---------------------------------------------------------------------------

/** A compact view of one of the user's latest verifications (R15.1). */
export interface LatestVerification {
  id: number;
  /** Overall outcome label (one of the six verification labels). */
  overall_label: string;
  /** Trust-independent signature validity (R12.9). */
  signature_valid: boolean;
  /** When the verification ran, ISO-8601. */
  created_at: string;
  /** Verified document name, when the backend records one. */
  document_name?: string | null;
}

/** The full user dashboard payload (R15). */
export interface UserDashboard {
  /** The user's certificates (public view, R15.1). */
  certificates: Certificate[];
  /** Count of the user's valid certificates (R15.1). */
  valid_certificates: number;
  /** Count of documents the user signed (R15.1). */
  documents_signed: number;
  /** The user's latest verifications (R15.1). */
  latest_verifications: LatestVerification[];
  /** Recent-activity feed scoped to this user's events (R15.2). */
  recent_activity: ActivityEntry[];
}

// ---------------------------------------------------------------------------
// Normalization helpers (tolerant to the backend's final key spelling)
// ---------------------------------------------------------------------------

function asObject(raw: unknown): Record<string, unknown> {
  return raw && typeof raw === "object" && !Array.isArray(raw)
    ? (raw as Record<string, unknown>)
    : {};
}

/** Coerce to a finite non-negative number; anything else -> 0. */
function toCount(value: unknown): number {
  const n = typeof value === "string" ? Number(value) : (value as number);
  return typeof n === "number" && Number.isFinite(n) && n >= 0 ? n : 0;
}

/** First defined value among the given keys of an object. */
function pick(obj: Record<string, unknown>, ...keys: string[]): unknown {
  for (const key of keys) {
    if (obj[key] !== undefined && obj[key] !== null) return obj[key];
  }
  return undefined;
}

/** Unwrap an array that may be bare or wrapped in `{ items|points: [] }`. */
function toArray(raw: unknown): unknown[] {
  if (Array.isArray(raw)) return raw;
  const obj = asObject(raw);
  if (Array.isArray(obj.items)) return obj.items;
  if (Array.isArray(obj.points)) return obj.points;
  return [];
}

/** Normalize one chart point: label from several key spellings, numeric value. */
function normalizePoint(raw: unknown): ChartPoint {
  const obj = asObject(raw);
  const label = pick(obj, "label", "date", "status", "name", "bucket");
  const value = pick(obj, "value", "count", "total", "y");
  return { label: label != null ? String(label) : "", value: toCount(value) };
}

/** Normalize a chart series found under any of the candidate keys. */
function normalizeSeries(
  charts: Record<string, unknown>,
  ...keys: string[]
): ChartPoint[] {
  return toArray(pick(charts, ...keys)).map(normalizePoint);
}

/** Normalize one activity/audit entry (R14.3, R15.2). */
function normalizeActivity(raw: unknown): ActivityEntry {
  const obj = asObject(raw);
  const userId = pick(obj, "user_id", "userId");
  return {
    id: toCount(obj.id),
    user_id: userId == null ? null : toCount(userId),
    event_type: String(pick(obj, "event_type", "eventType", "type") ?? ""),
    description: String(pick(obj, "description", "message") ?? ""),
    result: String(pick(obj, "result", "status") ?? ""),
    created_at: String(pick(obj, "created_at", "createdAt", "timestamp") ?? ""),
  };
}

/** Normalize an activity feed found under any of the candidate keys. */
function normalizeActivityFeed(
  obj: Record<string, unknown>,
  ...keys: string[]
): ActivityEntry[] {
  return toArray(pick(obj, ...keys)).map(normalizeActivity);
}

function normalizeCounts(raw: unknown): AdminCounts {
  const c = asObject(raw);
  return {
    total_users: toCount(pick(c, "total_users", "users")),
    certificates_issued: toCount(
      pick(c, "certificates_issued", "issued", "certificates")
    ),
    valid_certificates: toCount(pick(c, "valid_certificates", "valid")),
    expired_certificates: toCount(pick(c, "expired_certificates", "expired")),
    revoked_certificates: toCount(pick(c, "revoked_certificates", "revoked")),
    documents_signed: toCount(pick(c, "documents_signed", "signed")),
    documents_verified: toCount(pick(c, "documents_verified", "verified")),
    security_alerts: toCount(
      pick(c, "security_alerts", "alerts", "ai_alerts", "security")
    ),
  };
}

function normalizeAdminDashboard(raw: unknown): AdminDashboard {
  const root = asObject(raw);
  const charts = asObject(pick(root, "charts"));
  return {
    counts: normalizeCounts(pick(root, "counts") ?? root),
    charts: {
      issuance_over_time: normalizeSeries(
        charts,
        "issuance_over_time",
        "issuance",
        "issued_over_time"
      ),
      distribution_by_status: normalizeSeries(
        charts,
        "distribution_by_status",
        "status_distribution",
        "by_status"
      ),
      signing_activity: normalizeSeries(
        charts,
        "signing_activity",
        "signatures",
        "signing"
      ),
      ai_alerts: normalizeSeries(charts, "ai_alerts", "alerts", "ai"),
    },
    recent_activity: normalizeActivityFeed(
      root,
      "recent_activity",
      "activity",
      "audit"
    ),
  };
}

function normalizeVerification(raw: unknown): LatestVerification {
  const obj = asObject(raw);
  const name = pick(obj, "document_name", "documentName", "document");
  return {
    id: toCount(obj.id),
    overall_label: String(pick(obj, "overall_label", "label", "result") ?? ""),
    signature_valid: Boolean(pick(obj, "signature_valid", "valid")),
    created_at: String(pick(obj, "created_at", "createdAt", "timestamp") ?? ""),
    document_name: name == null ? null : String(name),
  };
}

function normalizeUserDashboard(raw: unknown): UserDashboard {
  const root = asObject(raw);
  const certs = pick(root, "certificates");
  return {
    // The backend returns the same public certificate view used elsewhere; we
    // pass it through untouched (the Certificate type already excludes keys).
    certificates: Array.isArray(certs) ? (certs as Certificate[]) : [],
    valid_certificates: toCount(pick(root, "valid_certificates", "valid")),
    documents_signed: toCount(pick(root, "documents_signed", "signed")),
    latest_verifications: toArray(
      pick(root, "latest_verifications", "verifications", "recent_verifications")
    ).map(normalizeVerification),
    recent_activity: normalizeActivityFeed(
      root,
      "recent_activity",
      "activity",
      "audit"
    ),
  };
}

// ---------------------------------------------------------------------------
// Public API
// ---------------------------------------------------------------------------

/**
 * Fetch the administrator dashboard aggregate (R14).
 *
 * Admin-only on the backend; a non-admin receives 403, surfaced as an
 * `ApiError` for the page's error state. The response is normalized so the page
 * always receives well-formed counts, four chart series, and an activity feed
 * regardless of the backend's final key spelling or envelope.
 */
export async function getAdminDashboard(): Promise<AdminDashboard> {
  const { data } = await api.get<unknown>("/dashboard/admin");
  return normalizeAdminDashboard(data);
}

/**
 * Fetch the current user's dashboard aggregate (R15).
 *
 * Available to any authenticated user; the backend scopes every field to the
 * caller (R15.2). The response is normalized into a well-formed
 * {@link UserDashboard} for the page.
 */
export async function getUserDashboard(): Promise<UserDashboard> {
  const { data } = await api.get<unknown>("/dashboard/me");
  return normalizeUserDashboard(data);
}
