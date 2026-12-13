/**
 * Axios API client (R17.4 error states).
 *
 * The client attaches the JWT from the auth store to every request and
 * centralizes error handling so pages receive a single, normalized `ApiError`
 * regardless of how the backend or network failed. The base URL comes from
 * `VITE_API_BASE_URL` (R18.3: client config from env, never hard-coded).
 */
import axios, {
  AxiosError,
  type AxiosInstance,
  type InternalAxiosRequestConfig,
} from "axios";

/** Normalized error shape surfaced to the UI for R17.4 error states. */
export interface ApiError {
  /** HTTP status, or 0 when the request never reached the server. */
  status: number;
  /** Human-readable message safe to render in an error state. */
  message: string;
  /** Optional field-level violations echoed from the backend (422). */
  details?: unknown;
}

const BASE_URL =
  import.meta.env.VITE_API_BASE_URL ?? "http://localhost:8000/api";

/**
 * Token accessor indirection.
 *
 * The auth store registers its getter here so the request interceptor can read
 * the current token without importing the store (which would create a cycle:
 * store -> client -> store). Defaults to reading persisted storage so the
 * client works even before the store mounts.
 */
let tokenGetter: () => string | null = () => readPersistedToken();

export const TOKEN_STORAGE_KEY = "certificai.token";

export function readPersistedToken(): string | null {
  try {
    return localStorage.getItem(TOKEN_STORAGE_KEY);
  } catch {
    return null;
  }
}

/** Register the function the request interceptor uses to read the JWT. */
export function setTokenGetter(getter: () => string | null): void {
  tokenGetter = getter;
}

/** Pull a human-readable message out of an arbitrary backend error body. */
function messageFromBody(body: unknown, fallback: string): string {
  if (typeof body === "string" && body.trim() !== "") return body;
  if (body && typeof body === "object") {
    const detail = (body as Record<string, unknown>).detail;
    if (typeof detail === "string") return detail;
    if (detail && typeof detail === "object") {
      const msg = (detail as Record<string, unknown>).message;
      if (typeof msg === "string") return msg;
    }
    const message = (body as Record<string, unknown>).message;
    if (typeof message === "string") return message;
  }
  return fallback;
}

/** Convert any Axios failure into the normalized {@link ApiError}. */
export function normalizeError(error: unknown): ApiError {
  if (axios.isAxiosError(error)) {
    const axiosError = error as AxiosError;
    if (axiosError.response) {
      const { status, data } = axiosError.response;
      return {
        status,
        message: messageFromBody(data, defaultMessageForStatus(status)),
        details: data,
      };
    }
    // No response: network error, timeout, or CORS failure.
    return {
      status: 0,
      message: "Network error: could not reach the server.",
    };
  }
  return {
    status: 0,
    message: error instanceof Error ? error.message : "Unexpected error.",
  };
}

function defaultMessageForStatus(status: number): string {
  switch (status) {
    case 400:
      return "The request was invalid.";
    case 401:
      return "Your session is invalid or has expired.";
    case 403:
      return "You are not allowed to perform this action.";
    case 404:
      return "The requested resource was not found.";
    case 422:
      return "Some of the submitted data is invalid.";
    case 500:
      return "The server encountered an error.";
    default:
      return "Request failed.";
  }
}

/** Create a configured Axios instance with JWT attach + error normalization. */
export function createApiClient(): AxiosInstance {
  const instance = axios.create({ baseURL: BASE_URL });

  instance.interceptors.request.use(
    (config: InternalAxiosRequestConfig) => {
      const token = tokenGetter();
      if (token) {
        config.headers.set("Authorization", `Bearer ${token}`);
      }
      return config;
    }
  );

  instance.interceptors.response.use(
    (response) => response,
    (error) => Promise.reject(normalizeError(error))
  );

  return instance;
}

/** Shared client instance used across the app. */
export const api = createApiClient();
