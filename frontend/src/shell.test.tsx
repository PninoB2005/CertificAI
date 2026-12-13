/**
 * Shell behavior tests (task 10.1): routing, role-gated nav, theme toggle,
 * and loading/error states (R17.1, R17.3, R17.4).
 */
import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";
import { cleanup, fireEvent, render, screen, waitFor } from "@testing-library/react";
import { MemoryRouter } from "react-router-dom";
import { renderWithShell, seedSession } from "./test/renderWithShell";
import { ThemeProvider } from "./theme/ThemeContext";
import { AuthProvider } from "./auth/AuthContext";
import { AppRoutes } from "./AppRoutes";
import { LoadingState, ErrorState } from "./components/states";

// Keep each test isolated: unmount the tree, reset the DOM theme class and storage.
afterEach(() => {
  cleanup();
  document.documentElement.classList.remove("dark");
  localStorage.clear();
});

describe("routing (R17.1)", () => {
  it("renders the Dashboard page at /dashboard", () => {
    renderWithShell({ role: "user", initialEntries: ["/dashboard"] });
    expect(
      screen.getByRole("heading", { name: "Dashboard" })
    ).toBeInTheDocument();
  });

  it("renders distinct pages for each sidebar route", () => {
    const cases: Array<[string, string]> = [
      ["/identity", "My Digital Identity"],
      ["/certificates", "My Certificates"],
      ["/certificates/request", "Request Certificate"],
      ["/sign", "Sign Document"],
      ["/verify", "Verify Signature"],
      ["/history", "History"],
      ["/ai", "Artificial Intelligence"],
      ["/settings", "Settings"],
    ];
    for (const [path, title] of cases) {
      const { unmount } = renderWithShell({
        role: "user",
        initialEntries: [path],
      });
      expect(screen.getByRole("heading", { name: title })).toBeInTheDocument();
      unmount();
    }
  });

  it("redirects an anonymous visitor to the login page", () => {
    renderWithShell({ role: null, initialEntries: ["/dashboard"] });
    expect(
      screen.getByRole("heading", { name: /sign in to certificai/i })
    ).toBeInTheDocument();
  });

  it("shows a not-found page for an unknown route", () => {
    renderWithShell({ role: "user", initialEntries: ["/does-not-exist"] });
    expect(
      screen.getByRole("heading", { name: /page not found/i })
    ).toBeInTheDocument();
  });
});

describe("role-gated navigation (R17.1)", () => {
  it("hides Administration from a non-admin user", () => {
    renderWithShell({ role: "user", initialEntries: ["/dashboard"] });
    const nav = screen.getByRole("navigation", { name: /primary/i });
    expect(nav).toBeInTheDocument();
    expect(
      screen.queryByRole("link", { name: /administration/i })
    ).not.toBeInTheDocument();
    // A user-visible item is still present.
    expect(
      screen.getByRole("link", { name: /my certificates/i })
    ).toBeInTheDocument();
  });

  it("shows Administration to an admin user", () => {
    renderWithShell({ role: "admin", initialEntries: ["/dashboard"] });
    expect(
      screen.getByRole("link", { name: /administration/i })
    ).toBeInTheDocument();
  });

  it("redirects a non-admin away from the /admin route", () => {
    renderWithShell({ role: "user", initialEntries: ["/admin"] });
    // Guard sends non-admins to the dashboard instead of the admin page.
    expect(
      screen.getByRole("heading", { name: "Dashboard" })
    ).toBeInTheDocument();
    expect(
      screen.queryByRole("heading", { name: "Administration" })
    ).not.toBeInTheDocument();
  });

  it("lets an admin reach the /admin route", () => {
    renderWithShell({ role: "admin", initialEntries: ["/admin"] });
    expect(
      screen.getByRole("heading", { name: "Administration" })
    ).toBeInTheDocument();
  });
});

describe("theme toggle (R17.3)", () => {
  beforeEach(() => {
    document.documentElement.classList.remove("dark");
  });

  it("switches between light and dark by toggling the root class", () => {
    seedSession("user");
    render(
      <ThemeProvider>
        <AuthProvider>
          <MemoryRouter initialEntries={["/dashboard"]}>
            <AppRoutes />
          </MemoryRouter>
        </AuthProvider>
      </ThemeProvider>
    );

    // Starts in light mode (no OS dark preference in jsdom).
    expect(document.documentElement.classList.contains("dark")).toBe(false);

    fireEvent.click(
      screen.getByRole("button", { name: /switch to dark mode/i })
    );
    expect(document.documentElement.classList.contains("dark")).toBe(true);

    // Button label flips; clicking again returns to light.
    fireEvent.click(
      screen.getByRole("button", { name: /switch to light mode/i })
    );
    expect(document.documentElement.classList.contains("dark")).toBe(false);
  });
});

describe("loading and error states (R17.4)", () => {
  it("renders a loading state with status role", () => {
    render(<LoadingState label="Loading things…" />);
    const status = screen.getByRole("status");
    expect(status).toHaveTextContent(/loading things/i);
    expect(screen.getByTestId("loading-state")).toBeInTheDocument();
  });

  it("renders an error state with alert role and retry", () => {
    const onRetry = vi.fn();
    render(<ErrorState message="It failed" onRetry={onRetry} />);
    const alert = screen.getByRole("alert");
    expect(alert).toHaveTextContent(/it failed/i);
    fireEvent.click(screen.getByRole("button", { name: /try again/i }));
    expect(onRetry).toHaveBeenCalledOnce();
  });
});

describe("login page async states (R17.4)", () => {
  afterEach(() => {
    vi.restoreAllMocks();
  });

  it("shows a loading state while signing in and an error state on failure", async () => {
    // Drive the auth store's axios call: hold the promise, then reject it so
    // the loading state shows first and the error state shows on failure.
    const { api } = await import("./api/client");
    let rejectLogin: (reason: unknown) => void = () => {};
    const pending = new Promise((_resolve, reject) => {
      rejectLogin = reject;
    });
    vi.spyOn(api, "post").mockReturnValue(pending as never);

    seedSession(null);
    render(
      <ThemeProvider>
        <AuthProvider>
          <MemoryRouter initialEntries={["/login"]}>
            <AppRoutes />
          </MemoryRouter>
        </AuthProvider>
      </ThemeProvider>
    );

    fireEvent.change(screen.getByRole("textbox", { name: /email/i }), {
      target: { value: "a@b.co" },
    });
    const pwd = document.querySelector<HTMLInputElement>(
      'input[name="password"]'
    )!;
    fireEvent.change(pwd, { target: { value: "secret" } });
    fireEvent.click(screen.getByRole("button", { name: /^sign in$/i }));

    // Loading state appears while the promise is pending.
    expect(await screen.findByTestId("loading-state")).toBeInTheDocument();

    // Reject to simulate a failed request; the error state should render.
    rejectLogin({ status: 401, message: "Invalid email or password" });
    await waitFor(() =>
      expect(screen.getByRole("alert")).toHaveTextContent(
        /invalid email or password/i
      )
    );
  });
});
