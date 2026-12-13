/**
 * Tests for the role-aware Dashboard (task 30, R14 / R15).
 *
 * Covers:
 *  - Admin dashboard: renders the eight stat cards (R14.1), the Recharts chart
 *    containers (R14.2), and the recent-activity feed from audit logs (R14.3).
 *  - User dashboard: renders the personal stat cards and latest verifications
 *    (R15.1), the scoped activity feed (R15.2), and quick-action buttons that
 *    navigate to Sign Document and Verify Signature (R15.3).
 *  - Role routing: an admin session fetches the admin aggregate; a user session
 *    fetches the user aggregate.
 *  - The error state when the admin fetch fails (e.g. a 403).
 *
 * The dashboard API module and the auth context are mocked so the page receives
 * controlled data and a controlled role without touching Axios or the network.
 * Recharts' `ResponsiveContainer` needs a `ResizeObserver` and a non-zero layout
 * box in jsdom, both stubbed below.
 */
import { afterEach, beforeAll, describe, expect, it, vi } from "vitest";
import {
  cleanup,
  fireEvent,
  render,
  screen,
  waitFor,
  within,
} from "@testing-library/react";
import { MemoryRouter, Route, Routes } from "react-router-dom";
import type { AdminDashboard, UserDashboard } from "../../api/dashboard";

// Recharts' ResponsiveContainer relies on ResizeObserver + element box metrics,
// neither of which jsdom implements. Stub both so the charts render a chart area.
beforeAll(() => {
  globalThis.ResizeObserver = class {
    observe() {}
    unobserve() {}
    disconnect() {}
  } as unknown as typeof ResizeObserver;

  Object.defineProperty(HTMLElement.prototype, "offsetWidth", {
    configurable: true,
    value: 600,
  });
  Object.defineProperty(HTMLElement.prototype, "offsetHeight", {
    configurable: true,
    value: 300,
  });
});

// Mock the dashboard API module (keep real types/helpers via importActual).
vi.mock("../../api/dashboard", async () => {
  const actual = await vi.importActual<typeof import("../../api/dashboard")>(
    "../../api/dashboard"
  );
  return {
    ...actual,
    getAdminDashboard: vi.fn(),
    getUserDashboard: vi.fn(),
  };
});

// Mock the auth context so each test controls the role-aware split directly.
let currentIsAdmin = false;
vi.mock("../../auth/AuthContext", () => ({
  useAuth: () => ({ isAdmin: currentIsAdmin }),
}));

import * as dashboardApi from "../../api/dashboard";
import DashboardPage from "./DashboardPage";

const getAdminDashboard = vi.mocked(dashboardApi.getAdminDashboard);
const getUserDashboard = vi.mocked(dashboardApi.getUserDashboard);

function makeAdminData(overrides: Partial<AdminDashboard> = {}): AdminDashboard {
  return {
    counts: {
      total_users: 12,
      certificates_issued: 34,
      valid_certificates: 20,
      expired_certificates: 8,
      revoked_certificates: 6,
      documents_signed: 50,
      documents_verified: 40,
      security_alerts: 3,
    },
    charts: {
      issuance_over_time: [
        { label: "2024-01", value: 2 },
        { label: "2024-02", value: 5 },
      ],
      distribution_by_status: [
        { label: "valid", value: 20 },
        { label: "expired", value: 8 },
        { label: "revoked", value: 6 },
      ],
      signing_activity: [{ label: "2024-02", value: 10 }],
      ai_alerts: [{ label: "2024-02", value: 3 }],
    },
    recent_activity: [
      {
        id: 1,
        user_id: 5,
        event_type: "document_signed",
        description: "User signed invoice.pdf",
        result: "success",
        created_at: "2024-02-01T10:00:00Z",
      },
    ],
    ...overrides,
  };
}

function makeUserData(overrides: Partial<UserDashboard> = {}): UserDashboard {
  return {
    certificates: [
      {
        id: 1,
        serial_number: "0a1b",
        subject: "CN=Ulla User",
        issuer: "CN=CertificAI Root CA",
        public_key_pem: "",
        cert_pem: "",
        signature_algorithm: "RSA-PSS-SHA256",
        issued_at: "2024-01-01T00:00:00Z",
        expires_at: "2025-01-01T00:00:00Z",
        status: "valid",
      },
    ],
    valid_certificates: 1,
    documents_signed: 4,
    latest_verifications: [
      {
        id: 7,
        overall_label: "FIRMA VÁLIDA",
        signature_valid: true,
        created_at: "2024-02-02T09:00:00Z",
        document_name: "contract.pdf",
      },
    ],
    recent_activity: [
      {
        id: 2,
        user_id: 1,
        event_type: "document_verified",
        description: "Verified contract.pdf",
        result: "success",
        created_at: "2024-02-02T09:00:00Z",
      },
    ],
    ...overrides,
  };
}

function renderDashboard(role: "admin" | "user") {
  currentIsAdmin = role === "admin";
  return render(
    <MemoryRouter initialEntries={["/dashboard"]}>
      <Routes>
        <Route path="/dashboard" element={<DashboardPage />} />
        <Route path="/sign" element={<div>Sign Document Page</div>} />
        <Route path="/verify" element={<div>Verify Signature Page</div>} />
      </Routes>
    </MemoryRouter>
  );
}

afterEach(() => {
  cleanup();
  vi.clearAllMocks();
  currentIsAdmin = false;
});

describe("Admin dashboard (R14)", () => {
  it("renders all eight stat cards, charts, and the activity feed", async () => {
    getAdminDashboard.mockResolvedValue(makeAdminData());
    renderDashboard("admin");

    // All eight counts render (R14.1).
    expect(await screen.findByTestId("stat-total-users")).toHaveTextContent("12");
    expect(screen.getByTestId("stat-certificates-issued")).toHaveTextContent("34");
    expect(screen.getByTestId("stat-valid-certificates")).toHaveTextContent("20");
    expect(screen.getByTestId("stat-expired-certificates")).toHaveTextContent("8");
    expect(screen.getByTestId("stat-revoked-certificates")).toHaveTextContent("6");
    expect(screen.getByTestId("stat-documents-signed")).toHaveTextContent("50");
    expect(screen.getByTestId("stat-documents-verified")).toHaveTextContent("40");
    expect(screen.getByTestId("stat-security-alerts")).toHaveTextContent("3");

    // The four chart containers render (R14.2).
    expect(screen.getByTestId("chart-issuance")).toBeInTheDocument();
    expect(screen.getByTestId("chart-distribution")).toBeInTheDocument();
    expect(screen.getByTestId("chart-signing")).toBeInTheDocument();
    expect(screen.getByTestId("chart-ai-alerts")).toBeInTheDocument();

    // Recent-activity feed from audit logs (R14.3).
    const feed = screen.getByTestId("activity-feed");
    expect(within(feed).getByTestId("activity-item")).toHaveTextContent(
      /document signed/i
    );

    // The admin fetch ran and the user one did not.
    expect(getAdminDashboard).toHaveBeenCalledTimes(1);
    expect(getUserDashboard).not.toHaveBeenCalled();
  });

  it("shows the error state when the admin fetch fails (e.g. 403)", async () => {
    getAdminDashboard.mockRejectedValue({
      status: 403,
      message: "You are not allowed to perform this action.",
    });
    renderDashboard("admin");

    expect(await screen.findByRole("alert")).toHaveTextContent(/not allowed/i);
    expect(screen.queryByTestId("stat-total-users")).not.toBeInTheDocument();
  });
});

describe("User dashboard (R15)", () => {
  it("renders cards, latest verifications, scoped activity, and quick actions", async () => {
    getUserDashboard.mockResolvedValue(makeUserData());
    renderDashboard("user");

    // Personal stat cards (R15.1).
    expect(await screen.findByTestId("stat-my-certificates")).toHaveTextContent("1");
    expect(screen.getByTestId("stat-valid-certificates")).toHaveTextContent("1");
    expect(screen.getByTestId("stat-documents-signed")).toHaveTextContent("4");

    // Latest verifications (R15.1).
    const verifications = screen.getByTestId("latest-verifications");
    expect(
      within(verifications).getByTestId("verification-item")
    ).toHaveTextContent(/FIRMA VÁLIDA/);

    // Scoped recent-activity feed (R15.2).
    expect(screen.getByTestId("activity-feed")).toHaveTextContent(
      /document verified/i
    );

    // Quick-action buttons point to the sign/verify routes (R15.3).
    expect(screen.getByTestId("quick-action-sign")).toHaveAttribute(
      "href",
      "/sign"
    );
    expect(screen.getByTestId("quick-action-verify")).toHaveAttribute(
      "href",
      "/verify"
    );

    // The user fetch ran and the admin one did not.
    expect(getUserDashboard).toHaveBeenCalledTimes(1);
    expect(getAdminDashboard).not.toHaveBeenCalled();
  });

  it("the Sign quick action navigates to the Sign Document view (R15.3)", async () => {
    getUserDashboard.mockResolvedValue(makeUserData());
    renderDashboard("user");

    fireEvent.click(await screen.findByTestId("quick-action-sign"));
    expect(await screen.findByText("Sign Document Page")).toBeInTheDocument();
  });

  it("the Verify quick action navigates to the Verify Signature view (R15.3)", async () => {
    getUserDashboard.mockResolvedValue(makeUserData());
    renderDashboard("user");

    fireEvent.click(await screen.findByTestId("quick-action-verify"));
    expect(await screen.findByText("Verify Signature Page")).toBeInTheDocument();
  });
});

describe("Role routing", () => {
  it("renders the user dashboard for a non-admin session", async () => {
    getUserDashboard.mockResolvedValue(makeUserData());
    renderDashboard("user");
    await waitFor(() => expect(getUserDashboard).toHaveBeenCalled());
    expect(screen.getByTestId("user-stat-cards")).toBeInTheDocument();
    expect(screen.queryByTestId("admin-stat-cards")).not.toBeInTheDocument();
  });
});
