/**
 * Profile API module (R4.1, R4.2).
 *
 * Centralized, typed surface over the authenticated user's own profile
 * endpoints so the Settings and identity pages never hard-code a path:
 *
 *   GET   /api/me   -> the safe profile view (name, email, role, identity).
 *   PATCH /api/me   -> update the editable fields and return the fresh view.
 *
 * Both calls go through the shared Axios client, which attaches the JWT and
 * normalizes failures into an `ApiError`. Email and role are intentionally not
 * part of the update payload: the backend `ProfileUpdate` schema only accepts
 * the display name and the three digital-identity attributes (R4.2), while
 * identity-defining fields (email, role) stay fixed.
 */
import { api } from "./client";
import type { User } from "../auth/types";

/**
 * The editable profile fields accepted by `PATCH /api/me` (R4.2).
 *
 * Field names match the backend `ProfileUpdate` schema exactly
 * (`app/schemas/auth.py`). Every field is optional so a caller can patch any
 * subset; omitted fields are left unchanged on the server.
 */
export interface ProfileUpdatePayload {
  /** Display name shown across the app. */
  name?: string;
  /** Digital-identity common name embedded into issued certificates (R4.3). */
  identity_common_name?: string | null;
  /** Digital-identity organization. */
  identity_organization?: string | null;
  /** Digital-identity country as a 2-letter ISO code. */
  identity_country?: string | null;
}

/** Fetch the authenticated user's profile and digital identity (R4.1). */
export async function getProfile(): Promise<User> {
  const { data } = await api.get<User>("/me");
  return data;
}

/** Update the editable profile fields and return the refreshed profile (R4.2). */
export async function updateProfile(
  payload: ProfileUpdatePayload
): Promise<User> {
  const { data } = await api.patch<User>("/me", payload);
  return data;
}
