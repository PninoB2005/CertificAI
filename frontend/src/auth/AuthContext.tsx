/**
 * Authentication context/store (login state, role, token persistence).
 *
 * Holds the current user and JWT, persists the token to `localStorage` so a
 * reload keeps the session, and registers its token getter with the Axios
 * client so every request carries the bearer token. The role exposed here
 * drives role-gated navigation (R17.1) and route guards.
 */
import {
  createContext,
  useCallback,
  useContext,
  useEffect,
  useMemo,
  useState,
  type ReactNode,
} from "react";
import {
  api,
  normalizeError,
  readPersistedToken,
  setTokenGetter,
  TOKEN_STORAGE_KEY,
  type ApiError,
} from "../api/client";
import type { Role, TokenResponse, User } from "./types";

interface AuthContextValue {
  user: User | null;
  token: string | null;
  role: Role | null;
  isAuthenticated: boolean;
  isAdmin: boolean;
  login: (email: string, password: string) => Promise<void>;
  register: (name: string, email: string, password: string) => Promise<void>;
  logout: () => void;
}

const AuthContext = createContext<AuthContextValue | null>(null);

const USER_STORAGE_KEY = "certificai.user";

function readPersistedUser(): User | null {
  try {
    const raw = localStorage.getItem(USER_STORAGE_KEY);
    return raw ? (JSON.parse(raw) as User) : null;
  } catch {
    return null;
  }
}

function persistSession(token: string | null, user: User | null): void {
  try {
    if (token) localStorage.setItem(TOKEN_STORAGE_KEY, token);
    else localStorage.removeItem(TOKEN_STORAGE_KEY);
    if (user) localStorage.setItem(USER_STORAGE_KEY, JSON.stringify(user));
    else localStorage.removeItem(USER_STORAGE_KEY);
  } catch {
    // Storage may be unavailable (private mode); session still works in-memory.
  }
}

export function AuthProvider({ children }: { children: ReactNode }) {
  const [token, setToken] = useState<string | null>(() =>
    readPersistedToken()
  );
  const [user, setUser] = useState<User | null>(() => readPersistedUser());

  // Keep the Axios interceptor reading the live token value.
  useEffect(() => {
    setTokenGetter(() => token);
  }, [token]);

  const applySession = useCallback((next: TokenResponse) => {
    setToken(next.access_token);
    setUser(next.user);
    persistSession(next.access_token, next.user);
  }, []);

  const login = useCallback(
    async (email: string, password: string) => {
      try {
        const { data } = await api.post<TokenResponse>("/auth/login", {
          email,
          password,
        });
        applySession(data);
      } catch (error) {
        throw error as ApiError;
      }
    },
    [applySession]
  );

  const register = useCallback(
    async (name: string, email: string, password: string) => {
      try {
        // Register, then log in so the user lands authenticated.
        await api.post("/auth/register", { name, email, password });
        const { data } = await api.post<TokenResponse>("/auth/login", {
          email,
          password,
        });
        applySession(data);
      } catch (error) {
        throw error as ApiError;
      }
    },
    [applySession]
  );

  const logout = useCallback(() => {
    // Best-effort server notice; the stateless JWT is dropped client-side (R2.4).
    api.post("/auth/logout").catch((error) => void normalizeError(error));
    setToken(null);
    setUser(null);
    persistSession(null, null);
  }, []);

  const value = useMemo<AuthContextValue>(
    () => ({
      user,
      token,
      role: user?.role ?? null,
      isAuthenticated: Boolean(token),
      isAdmin: user?.role === "admin",
      login,
      register,
      logout,
    }),
    [user, token, login, register, logout]
  );

  return <AuthContext.Provider value={value}>{children}</AuthContext.Provider>;
}

/** Access the auth context; throws if used outside the provider. */
export function useAuth(): AuthContextValue {
  const ctx = useContext(AuthContext);
  if (!ctx) {
    throw new Error("useAuth must be used within an AuthProvider");
  }
  return ctx;
}
