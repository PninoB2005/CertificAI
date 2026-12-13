/**
 * Tests for the Administration page (task 30, R16.3).
 *
 * Covers the three tabbed sections, each backed by its centralized API module:
 *  - Certificates: the platform-wide certificate table (R7.4).
 *  - Audit logs: the audit trail with user, event type, timestamp, description,
 *    and result (R16.2/R16.3) — asserting the rows render.
 *  - AI alerts: the medium/high-risk alerts (R13.5).
 *
 * The certificate, audit, and AI API modules are mocked so the page receives
 * controlled data without touching Axios or the network.
 */
import { afterEach, describe, expect, it, vi } from "vitest";
import {
  cleanup,
  fireEvent,
  render,
  screen,
  waitFor,
  within,
} from "@testing-library/react";
import { MemoryRouter } from "react-router-dom";
import type { Certificate } from "../api/certificates";
import type { AuditEntry } from "../api/audit";
import type { AiAlert } from "../api/ai";

vi.mock("../api/certificates", async () => {
  const actual = await vi.importActual<typeof import("../api/certificates")>(
    "../api/certificates"
  );
  return { ...actual, listCertificates: vi.fn() };
});
vi.mock("../api/audit", async () => {
  const actual = await vi.importActual<typeof import("../api/audit")>(
    "../api/audit"
  );
  return { ...actual, listAuditEntries: vi.fn() };
});
vi.mock("../api/ai", async () => {
  const actual = await vi.importActual<typeof import("../api/ai")>("../api/ai");
  return { ...actual, listAiAlerts: vi.fn() };
});

import * as certApi from "../api/certificates";
import * as auditApi from "../api/audit";
import * as aiApi from "../api/ai";
import AdministrationPage from "./AdministrationPage";

const listCertificates = vi.mocked(certApi.listCertificates);
const listAuditEntries = vi.mocked(auditApi.listAuditEntries);
const listAiAlerts = vi.mocked(aiApi.listAiAlerts);

function makeCert(overrides: Partial<Certificate> = {}): Certificate {
  return {
    id: 1,
    serial_number: "0a1b2c3d",
    subject: "CN=Ada Lovelace,O=CertificAI,C=CO",
    issuer: "CN=CertificAI Root CA",
    public_key_pem: "",
    cert_pem: "",
    signature_algorithm: "RSA-PSS-SHA256",
    issued_at: "2024-01-01T00:00:00Z",
    expires_at: "2025-01-01T00:00:00Z",
    status: "valid",
    ...overrides,
  };
}

function makeAudit(overrides: Partial<AuditEntry> = {}): AuditEntry {
  return {
    id: 10,
    user_id: 3,
    event_type: "document_signed",
    description: "User signed invoice.pdf",
    result: "success",
    created_at: "2024-02-01T10:00:00Z",
    ...overrides,
  };
}

function makeAlert(overrides: Partial<AiAlert> = {}): AiAlert {
  return {
    id: 1,
    request_id: 42,
    risk_level: "high",
    explanation: "Anomalous feature profile.",
    features: {},
    created_at: "2024-02-01T10:00:00Z",
    ...overrides,
  };
}

function renderPage() {
  return render(
    <MemoryRouter>
      <AdministrationPage />
    </MemoryRouter>
  );
}

afterEach(() => {
  cleanup();
  vi.clearAllMocks();
});

describe("Administration page (R16.3)", () => {
  it("exposes the three sections as tabs and opens Certificates by default", async () => {
    listCertificates.mockResolvedValue([makeCert()]);
    listAuditEntries.mockResolvedValue([makeAudit()]);
    listAiAlerts.mockResolvedValue([makeAlert()]);

    renderPage();

    // All three tabs are present.
    expect(screen.getByTestId("admin-tab-certificates")).toBeInTheDocument();
    expect(screen.getByTestId("admin-tab-audit")).toBeInTheDocument();
    expect(screen.getByTestId("admin-tab-alerts")).toBeInTheDocument();

    // Certificates section renders by default, platform-wide (R7.4).
    const certTable = await screen.findByTestId("admin-certificates");
    expect(within(certTable).getByText(/Ada Lovelace/)).toBeInTheDocument();
    expect(within(certTable).getByText("0a1b2c3d")).toBeInTheDocument();
  });

  it("renders the audit-log rows with user, event type, description, and result (R16.2/R16.3)", async () => {
    listCertificates.mockResolvedValue([makeCert()]);
    listAuditEntries.mockResolvedValue([
      makeAudit({ id: 10, event_type: "login", description: "User logged in", result: "success" }),
      makeAudit({
        id: 11,
        user_id: null,
        event_type: "login",
        description: "Failed login",
        result: "failure",
      }),
    ]);
    listAiAlerts.mockResolvedValue([]);

    renderPage();

    // Switch to the audit tab.
    fireEvent.click(screen.getByTestId("admin-tab-audit"));

    const auditTable = await screen.findByTestId("admin-audit");
    const rows = within(auditTable).getAllByTestId("audit-row");
    expect(rows).toHaveLength(2);

    // The audit endpoint was consulted (R16.3).
    expect(listAuditEntries).toHaveBeenCalled();

    // Row fields: user (#3 / system), event type, description, result.
    expect(rows[0]).toHaveTextContent("#3");
    expect(rows[0]).toHaveTextContent("login");
    expect(rows[0]).toHaveTextContent("User logged in");
    expect(rows[0]).toHaveTextContent(/success/i);
    // A null user renders as "system".
    expect(rows[1]).toHaveTextContent(/system/i);
    expect(rows[1]).toHaveTextContent(/failure/i);
  });

  it("renders the AI alerts section with a risk badge and explanation (R13.5)", async () => {
    listCertificates.mockResolvedValue([makeCert()]);
    listAuditEntries.mockResolvedValue([makeAudit()]);
    listAiAlerts.mockResolvedValue([makeAlert()]);

    renderPage();

    fireEvent.click(screen.getByTestId("admin-tab-alerts"));

    const alertsTable = await screen.findByTestId("admin-alerts");
    expect(within(alertsTable).getByTestId("risk-badge-high")).toBeInTheDocument();
    expect(within(alertsTable).getByText(/Anomalous feature profile/)).toBeInTheDocument();
    expect(within(alertsTable).getByText("#42")).toBeInTheDocument();
    expect(listAiAlerts).toHaveBeenCalled();
  });

  it("surfaces the error state when the audit fetch fails", async () => {
    listCertificates.mockResolvedValue([makeCert()]);
    listAuditEntries.mockRejectedValue({
      status: 403,
      message: "You are not allowed to perform this action.",
    });
    listAiAlerts.mockResolvedValue([]);

    renderPage();
    fireEvent.click(screen.getByTestId("admin-tab-audit"));

    expect(await screen.findByRole("alert")).toHaveTextContent(/not allowed/i);
    await waitFor(() =>
      expect(screen.queryByTestId("admin-audit")).not.toBeInTheDocument()
    );
  });
});
