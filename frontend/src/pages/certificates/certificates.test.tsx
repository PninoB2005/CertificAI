/**
 * Tests for the certificate pages (task 18).
 *
 * Covers the My Certificates table rendering with colored status badges
 * (R7.1) and the Request Certificate form behavior (R6 UI): submitting the
 * form, the one-time encrypted key download, and the "save it now" warning.
 * The certificate API module is mocked so the pages receive controlled data
 * without touching Axios or the network.
 */
import { afterEach, describe, expect, it, vi } from "vitest";
import {
  cleanup,
  fireEvent,
  render,
  screen,
  waitFor,
} from "@testing-library/react";
import { MemoryRouter } from "react-router-dom";
import type {
  Certificate,
  CertificateRequestResponse,
} from "../../api/certificates";

// Mock the certificate API module. Each test sets the resolved values it needs.
vi.mock("../../api/certificates", async () => {
  const actual = await vi.importActual<
    typeof import("../../api/certificates")
  >("../../api/certificates");
  return {
    ...actual,
    listCertificates: vi.fn(),
    requestCertificate: vi.fn(),
    triggerTextDownload: vi.fn(),
    canDownload: () => true,
  };
});

import * as certApi from "../../api/certificates";
import CertificatesPage from "./CertificatesPage";
import RequestCertificatePage from "./RequestCertificatePage";

const listCertificates = vi.mocked(certApi.listCertificates);
const requestCertificate = vi.mocked(certApi.requestCertificate);
const triggerTextDownload = vi.mocked(certApi.triggerTextDownload);

function makeCert(overrides: Partial<Certificate> = {}): Certificate {
  return {
    id: 1,
    serial_number: "0a1b2c3d",
    subject: "CN=Ada Lovelace,O=CertificAI,C=CO",
    issuer: "CN=CertificAI Root CA",
    public_key_pem: "-----BEGIN PUBLIC KEY-----\nMII...\n-----END PUBLIC KEY-----",
    cert_pem: "-----BEGIN CERTIFICATE-----\nMII...\n-----END CERTIFICATE-----",
    signature_algorithm: "RSA-PSS-SHA256",
    issued_at: "2024-01-01T00:00:00Z",
    expires_at: "2025-01-01T00:00:00Z",
    status: "valid",
    ...overrides,
  };
}

afterEach(() => {
  cleanup();
  vi.clearAllMocks();
});

describe("My Certificates table (R7.1)", () => {
  it("renders a row per certificate with holder, serial, algorithm, and a colored status badge", async () => {
    listCertificates.mockResolvedValue([
      makeCert({ id: 1, serial_number: "aaaa", status: "valid" }),
      makeCert({
        id: 2,
        serial_number: "bbbb",
        status: "expired",
        subject: "CN=Grace Hopper,O=CertificAI,C=US",
      }),
      makeCert({
        id: 3,
        serial_number: "cccc",
        status: "revoked",
        subject: "CN=Alan Turing,O=CertificAI,C=UK",
      }),
    ]);

    render(
      <MemoryRouter>
        <CertificatesPage />
      </MemoryRouter>
    );

    // Loading resolves to the table with holder names from the subject CN.
    expect(await screen.findByText("Ada Lovelace")).toBeInTheDocument();
    expect(screen.getByText("Grace Hopper")).toBeInTheDocument();
    expect(screen.getByText("Alan Turing")).toBeInTheDocument();

    // Serial numbers and signature algorithm are shown.
    expect(screen.getByText("aaaa")).toBeInTheDocument();
    expect(screen.getAllByText("RSA-PSS-SHA256")).toHaveLength(3);

    // One colored badge per status value (R7.1).
    expect(screen.getByTestId("status-badge-valid")).toHaveTextContent("Valid");
    expect(screen.getByTestId("status-badge-expired")).toHaveTextContent(
      "Expired"
    );
    expect(screen.getByTestId("status-badge-revoked")).toHaveTextContent(
      "Revoked"
    );
  });

  it("shows an empty state when the user has no certificates", async () => {
    listCertificates.mockResolvedValue([]);
    render(
      <MemoryRouter>
        <CertificatesPage />
      </MemoryRouter>
    );
    expect(
      await screen.findByText(/you have no certificates yet/i)
    ).toBeInTheDocument();
  });

  it("renders an error state when the list request fails", async () => {
    listCertificates.mockRejectedValue({ status: 500, message: "Boom" });
    render(
      <MemoryRouter>
        <CertificatesPage />
      </MemoryRouter>
    );
    expect(await screen.findByRole("alert")).toHaveTextContent("Boom");
  });
});

describe("Request Certificate form (R6 UI)", () => {
  function fillAndSubmit(password: string, confirm = password) {
    fireEvent.change(
      document.querySelector('input[name="key_password"]')!,
      { target: { value: password } }
    );
    fireEvent.change(
      document.querySelector('input[name="confirm_password"]')!,
      { target: { value: confirm } }
    );
    fireEvent.click(
      screen.getByRole("button", { name: /request certificate/i })
    );
  }

  const response: CertificateRequestResponse = {
    certificate: makeCert({ serial_number: "f00d", status: "valid" }),
    encrypted_private_key:
      "-----BEGIN ENCRYPTED PRIVATE KEY-----\nMII...\n-----END ENCRYPTED PRIVATE KEY-----",
    risk_level: "low",
  };

  it("shows the password policy hint and a key type select", () => {
    render(
      <MemoryRouter>
        <RequestCertificatePage />
      </MemoryRouter>
    );
    expect(screen.getByText(/at least 12 characters/i)).toBeInTheDocument();
    expect(
      document.querySelector('select[name="key_algorithm"]')
    ).toBeInTheDocument();
  });

  it("submits the request, triggers the one-time key download, and shows the save-now warning", async () => {
    requestCertificate.mockResolvedValue(response);

    render(
      <MemoryRouter>
        <RequestCertificatePage />
      </MemoryRouter>
    );

    fillAndSubmit("Str0ng-Passw0rd!");

    await waitFor(() =>
      expect(requestCertificate).toHaveBeenCalledWith({
        key_password: "Str0ng-Passw0rd!",
        key_algorithm: "rsa",
      })
    );

    // The encrypted private key is downloaded exactly once (R6.3).
    await waitFor(() =>
      expect(triggerTextDownload).toHaveBeenCalledWith(
        response.encrypted_private_key,
        expect.stringContaining("f00d"),
        expect.any(String)
      )
    );

    // The loud "won't be shown again" warning is displayed.
    const warning = await screen.findByTestId("key-warning");
    expect(warning).toHaveTextContent(/will not be shown again/i);
  });

  it("rejects mismatched passwords before calling the API", async () => {
    render(
      <MemoryRouter>
        <RequestCertificatePage />
      </MemoryRouter>
    );

    fillAndSubmit("Str0ng-Passw0rd!", "different");

    expect(await screen.findByRole("alert")).toHaveTextContent(
      /passwords do not match/i
    );
    expect(requestCertificate).not.toHaveBeenCalled();
  });

  it("surfaces a server policy-violation error without downloading a key", async () => {
    requestCertificate.mockRejectedValue({
      status: 422,
      message: "Password must contain a symbol",
    });

    render(
      <MemoryRouter>
        <RequestCertificatePage />
      </MemoryRouter>
    );

    fillAndSubmit("weakpassword12");

    expect(await screen.findByRole("alert")).toHaveTextContent(
      /must contain a symbol/i
    );
    expect(triggerTextDownload).not.toHaveBeenCalled();
  });
});
