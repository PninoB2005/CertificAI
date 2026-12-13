/**
 * Test helper: render the app shell under a MemoryRouter with a seeded session.
 *
 * It primes `localStorage` with a token and user (so `AuthProvider` starts
 * authenticated with the requested role) and mounts the real route table, so
 * tests exercise routing, role-gated nav, and the shared layout exactly as the
 * app wires them.
 */
import { render } from "@testing-library/react";
import { MemoryRouter } from "react-router-dom";
import { ThemeProvider } from "../theme/ThemeContext";
import { AuthProvider } from "../auth/AuthContext";
import { AppRoutes } from "../AppRoutes";
import type { Role, User } from "../auth/types";
import { TOKEN_STORAGE_KEY } from "../api/client";

export function makeUser(role: Role = "user"): User {
  return {
    id: 1,
    email: role === "admin" ? "admin@example.com" : "user@example.com",
    name: role === "admin" ? "Ada Admin" : "Ulla User",
    role,
    identity: { common_name: null, organization: null, country: null },
  };
}

interface RenderOptions {
  /** Seed an authenticated session with the given role (omit for anonymous). */
  role?: Role | null;
  /** Initial route(s). */
  initialEntries?: string[];
}

export function seedSession(role: Role | null): void {
  if (role) {
    localStorage.setItem(TOKEN_STORAGE_KEY, "test.jwt.token");
    localStorage.setItem("certificai.user", JSON.stringify(makeUser(role)));
  } else {
    localStorage.removeItem(TOKEN_STORAGE_KEY);
    localStorage.removeItem("certificai.user");
  }
}

export function renderWithShell({
  role = "user",
  initialEntries = ["/dashboard"],
}: RenderOptions = {}) {
  seedSession(role);
  return render(
    <ThemeProvider>
      <AuthProvider>
        <MemoryRouter initialEntries={initialEntries}>
          <AppRoutes />
        </MemoryRouter>
      </AuthProvider>
    </ThemeProvider>
  );
}
