/**
 * AI risk-analysis API module and domain types (R13.5).
 *
 * This is the single centralized surface over the admin-only endpoint
 * `GET /api/ai/alerts`, which lists the AI alerts created for medium/high-risk
 * certificate requests (R13.2). Centralizing the call here means reconciling
 * the final backend contract (backend task 27, running in parallel) is a
 * one-file change: the Artificial Intelligence page consumes only
 * {@link listAiAlerts} and the {@link AiAlert} type and never hard-codes a path
 * or JSON key.
 *
 * ── Assumed backend contract (to reconcile with backend task 27) ────────────
 *   GET /api/ai/alerts   auth: admin only (require_admin). A non-admin caller
 *                        receives 403; an unauthenticated one 401. Both surface
 *                        through the shared client as a normalized `ApiError`
 *                        and are rendered by the page's error state.
 *                        -> 200 JSON: a bare array of alert objects (matching
 *                           the sibling `GET /api/audit` precedent, which also
 *                           returns a bare `list[...]`). A `{ "alerts": [...] }`
 *                           envelope is also tolerated, see `unwrapAlerts`.
 *
 *   Each alert object carries (mirrors `app/models/ai_alert.py`):
 *     id          number   alert id
 *     request_id  number   the flagged certificate request's id
 *     risk_level  string   "low" | "medium" | "high" (in practice only
 *                          medium/high are ever persisted, R13.2)
 *     explanation string   human-readable reason for the alert (R13.2)
 *     features    object   contributing feature map (feature name -> value).
 *                          The model column is `features_json` (Text); the
 *                          serializer is assumed to parse it into a JSON object.
 *                          A raw JSON string is also tolerated, see
 *                          `normalizeFeatures`.
 *     created_at  string   ISO-8601 timestamp
 * ─────────────────────────────────────────────────────────────────────────
 */
import { api } from "./client";

/** Risk levels the AI module can assign (R13.1). Only medium/high are alerted. */
export type RiskLevel = "low" | "medium" | "high";

/** A feature map: contributing feature name -> value (number, string, or bool). */
export type AlertFeatures = Record<string, number | string | boolean | null>;

/**
 * An AI alert as returned by `GET /api/ai/alerts` (R13.2, R13.5).
 *
 * Mirrors the `ai_alerts` row: the flagged request, the risk level, the
 * human-readable explanation, the contributing features, and when it was
 * created. Contains no certificate or signature material — the AI layer only
 * ever reads/writes alert data (R13.4).
 */
export interface AiAlert {
  id: number;
  request_id: number;
  risk_level: RiskLevel;
  explanation: string;
  features: AlertFeatures;
  created_at: string;
}

/**
 * Accept either a bare array (the assumed/primary shape, matching
 * `GET /api/audit`) or an `{ alerts: [...] }` / `{ items: [...] }` envelope, so
 * a late tweak to the backend envelope does not break the page.
 */
function unwrapAlerts(data: unknown): unknown[] {
  if (Array.isArray(data)) return data;
  if (data && typeof data === "object") {
    const obj = data as Record<string, unknown>;
    if (Array.isArray(obj.alerts)) return obj.alerts;
    if (Array.isArray(obj.items)) return obj.items;
  }
  return [];
}

/**
 * Coerce the `features` field into a plain object.
 *
 * The backend column is `features_json` (Text). Whether the serializer returns
 * a parsed object (assumed) or passes the raw JSON string through, the page
 * always receives a map it can render readably.
 */
function normalizeFeatures(raw: unknown): AlertFeatures {
  if (raw && typeof raw === "object" && !Array.isArray(raw)) {
    return raw as AlertFeatures;
  }
  if (typeof raw === "string" && raw.trim() !== "") {
    try {
      const parsed = JSON.parse(raw);
      if (parsed && typeof parsed === "object" && !Array.isArray(parsed)) {
        return parsed as AlertFeatures;
      }
    } catch {
      /* fall through to empty map */
    }
  }
  return {};
}

/** Normalize one raw alert object from the wire into an {@link AiAlert}. */
function normalizeAlert(raw: unknown): AiAlert {
  const obj = (raw ?? {}) as Record<string, unknown>;
  return {
    id: Number(obj.id ?? 0),
    request_id: Number(obj.request_id ?? 0),
    risk_level: (obj.risk_level as RiskLevel) ?? "low",
    explanation: typeof obj.explanation === "string" ? obj.explanation : "",
    features: normalizeFeatures(obj.features ?? obj.features_json),
    created_at: typeof obj.created_at === "string" ? obj.created_at : "",
  };
}

/**
 * List the AI alerts for medium/high-risk certificate requests (R13.5).
 *
 * Admin-only on the backend; a non-admin receives 403, surfaced as an
 * `ApiError` for the page's error state. The response is normalized so the page
 * always receives a well-formed {@link AiAlert}[] regardless of whether the
 * backend returns a bare array or an envelope, and whether `features` arrives
 * as an object or a JSON string.
 */
export async function listAiAlerts(): Promise<AiAlert[]> {
  const { data } = await api.get<unknown>("/ai/alerts");
  return unwrapAlerts(data).map(normalizeAlert);
}
