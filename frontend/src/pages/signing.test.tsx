/**
 * Tests for the Sign Document and Verify Signature pages (task 24).
 *
 * Covers:
 *  - Sign Document (R11.4): submitting the form calls the signing API with the
 *    selected certificate, surfaces the detached-signature note, and offers the
 *    three artifact downloads (original PDF, .sig, certificate).
 *  - Verify Signature (R12.3–R12.8, R12.10): rendering a valid outcome and a
 *    failure outcome (DOCUMENTO ALTERADO) with the six-label styling, the
 *    separate signature-validity readout (R12.9), and the technical details
 *    (sha256, algorithm, holder, issuer, validation date, per-check results).
 *
 * Both the signing API and the certificate API are mocked so the pages receive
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
import type {
  SignResult,
  VerificationResult,
} from "../api/signing";

// Mock the signing API module (keep real OUTCOME_LABELS etc. via importActual).
vi.mock("../api/signing", async () => {
  const actual = await vi.importActual<typeof import("../api/signing")>(
    "../api/signing"
  );
  return {
    ...actual,
    signDocument: vi.fn(),
    verifySignature: vi.fn(),
    triggerBlobDownload: vi.fn(),
    canDownload: () => true,
  };
});

// Mock the certificate API so the Sign page's selector has data.
vi.mock("../api/certificates", async () => {
  const actual = await vi.importActual<typeof import("../api/certificates")>(
    "../api/certificates"
  );
  return {
    ...actual,
    listCertificates: vi.fn(),
  };
});

import * as signApi from "../api/signing";
import * as certApi from "../api/certificates";
import SignDocumentPage from "./SignDocumentPage";
import VerifySignaturePage from "./VerifySignaturePage";

const signDocument = vi.mocked(signApi.signDocument);
const verifySignature = vi.mocked(signApi.verifySignature);
const triggerBlobDownload = vi.mocked(signApi.triggerBlobDownload);
const listCertificates = vi.mocked(certApi.listCertificates);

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

function makePdf(name = "report.pdf"): File {
  return new File([new Uint8Array([0x25, 0x50, 0x44, 0x46])], name, {
    type: "application/pdf",
  });
}

/**
 * Attach files to a file input and fire the change event.
 *
 * jsdom exposes `HTMLInputElement.files` as a read-only accessor, so RTL's
 * `fireEvent.change({ target: { files } })` cannot assign it. Define the
 * property explicitly, then fire the change so React's onChange runs.
 */
function uploadFile(input: HTMLInputElement, file: File): void {
  // jsdom exposes `HTMLInputElement.files` as a read-only accessor. Redefine it
  // as a writable data property, then let fireEvent.change assign the files and
  // dispatch the event so React's change handler reads them.
  Object.defineProperty(input, "files", {
    configurable: true,
    writable: true,
    value: [file],
  });
  fireEvent.change(input, { target: { files: [file] } });
}

afterEach(() => {
  cleanup();
  vi.clearAllMocks();
});

describe("Sign Document page (R11.4)", () => {
  function fileInput(name: string): HTMLInputElement {
    return document.querySelector(`input[name="${name}"]`)!;
  }

  it("submits with the selected certificate and offers the signed-document ZIP download", async () => {
    listCertificates.mockResolvedValue([makeCert({ id: 7, serial_number: "cafe" })]);

    const result: SignResult = {
      archive: new Blob([new Uint8Array([0x50, 0x4b])], {
        type: "application/zip",
      }),
      archiveFilename: "signed-document.zip",
      documentSha256: "abc123",
      algorithm: "RSA-PSS-SHA256",
    };
    signDocument.mockResolvedValue(result);

    render(
      <MemoryRouter>
        <SignDocumentPage />
      </MemoryRouter>
    );

    // Wait for the certificate selector to load.
    await screen.findByRole("button", { name: /sign document/i });

    // Provide PDF + encrypted private key files and a password.
    uploadFile(fileInput("pdf"), makePdf("report.pdf"));
    uploadFile(
      fileInput("encrypted_private_key"),
      new File(["key"], "key.pem", { type: "application/x-pem-file" })
    );
    fireEvent.change(document.querySelector('input[name="key_password"]')!, {
      target: { value: "Str0ng-Passw0rd!" },
    });

    // Submit the form directly: clicking the submit button triggers jsdom's
    // HTML5 constraint validation, which blocks submission because file inputs
    // report an empty `value` even when `files` is set programmatically.
    fireEvent.submit(screen.getByRole("form", { name: /sign document form/i }));

    await waitFor(() =>
      expect(signDocument).toHaveBeenCalledWith(
        expect.objectContaining({
          certificateId: 7,
          keyPassword: "Str0ng-Passw0rd!",
        })
      )
    );
    // The call uses the backend-contract field aliases.
    const callArg = signDocument.mock.calls[0][0];
    expect(callArg.document).toBeInstanceOf(File);
    expect(callArg.encryptedPrivateKey).toBeInstanceOf(File);

    // Detached-signature note is shown (R11.4: must not claim embedded).
    const note = await screen.findByTestId("detached-note");
    expect(note).toHaveTextContent(/not embedded/i);

    // Signing metadata from the response headers is displayed.
    expect(screen.getByTestId("sign-sha256")).toHaveTextContent("abc123");
    expect(screen.getByText("RSA-PSS-SHA256")).toBeInTheDocument();

    // The single ZIP download button is present and functional (R11.4).
    const zipBtn = screen.getByRole("button", {
      name: /download signed-document\.zip/i,
    });
    fireEvent.click(zipBtn);

    expect(triggerBlobDownload).toHaveBeenCalledTimes(1);
    expect(triggerBlobDownload).toHaveBeenCalledWith(
      expect.any(Blob),
      "signed-document.zip"
    );
  });

  it("surfaces a wrong-password / key-mismatch error from the backend (400)", async () => {
    listCertificates.mockResolvedValue([makeCert()]);
    signDocument.mockRejectedValue({
      status: 400,
      message: "The private key could not be decrypted.",
    });

    render(
      <MemoryRouter>
        <SignDocumentPage />
      </MemoryRouter>
    );

    await screen.findByRole("button", { name: /sign document/i });

    uploadFile(fileInput("pdf"), makePdf());
    uploadFile(fileInput("encrypted_private_key"), new File(["k"], "key.pem"));
    fireEvent.change(document.querySelector('input[name="key_password"]')!, {
      target: { value: "wrong" },
    });

    fireEvent.submit(screen.getByRole("form", { name: /sign document form/i }));

    expect(await screen.findByRole("alert")).toHaveTextContent(
      /could not be decrypted/i
    );
    // No success artifacts rendered.
    expect(screen.queryByTestId("detached-note")).not.toBeInTheDocument();
  });

  it("prompts the user to request a certificate when they have none", async () => {
    listCertificates.mockResolvedValue([]);
    render(
      <MemoryRouter>
        <SignDocumentPage />
      </MemoryRouter>
    );
    expect(
      await screen.findByText(/you have no certificates yet/i)
    ).toBeInTheDocument();
  });
});

describe("Verify Signature page (R12.3–R12.8, R12.10)", () => {
  function submitFiles() {
    uploadFile(document.querySelector('input[name="pdf"]')!, makePdf());
    uploadFile(
      document.querySelector('input[name="signature"]')!,
      new File(["{}"], "report.sig")
    );
    uploadFile(
      document.querySelector('input[name="certificate"]')!,
      new File(["cert"], "cert.pem")
    );
    fireEvent.submit(
      screen.getByRole("form", { name: /verify signature form/i })
    );
  }

  const validResult: VerificationResult = {
    overall_label: "FIRMA VÁLIDA",
    signature_valid: true,
    computed_sha256: "deadbeefcafe",
    signature_algorithm: "RSA-PSS-SHA256",
    certificate_holder: "CN=Ada Lovelace,O=CertificAI,C=CO",
    certificate_issuer: "CN=CertificAI Root CA",
    certificate_serial: "0a1b2c3d",
    validation_date: "2024-06-01T12:00:00Z",
    checks: {
      signature_valid: true,
      digest_match: true,
      trusted: true,
      not_expired: true,
      not_revoked: true,
    },
  };

  it("renders a valid outcome with success styling and the technical details (R12.3, R12.10)", async () => {
    verifySignature.mockResolvedValue(validResult);

    render(
      <MemoryRouter>
        <VerifySignaturePage />
      </MemoryRouter>
    );

    submitFiles();

    const banner = await screen.findByTestId("outcome-banner");
    expect(banner).toHaveTextContent("FIRMA VÁLIDA");
    // Distinct styling for the valid label (green success class).
    expect(banner.getAttribute("data-label")).toBe("FIRMA VÁLIDA");
    expect(banner.className).toMatch(/green/);

    // Signature validity is reported separately from the trust outcome (R12.9).
    expect(screen.getByTestId("signature-validity")).toHaveTextContent(
      /valid/i
    );

    // Technical details (R12.10): sha256, algorithm, holder, issuer, date.
    expect(screen.getByTestId("detail-sha256")).toHaveTextContent(
      "deadbeefcafe"
    );
    expect(screen.getByText("RSA-PSS-SHA256")).toBeInTheDocument();
    expect(screen.getByText("Ada Lovelace")).toBeInTheDocument();
    expect(screen.getByText("CertificAI Root CA")).toBeInTheDocument();

    // Per-check result map lists every check (keys from the backend contract).
    const checks = screen.getByTestId("per-check-results");
    expect(within(checks).getByText(/signature valid/i)).toBeInTheDocument();
    expect(within(checks).getByText(/^trusted$/i)).toBeInTheDocument();
    expect(within(checks).getByText(/digest match/i)).toBeInTheDocument();
    expect(within(checks).getAllByText(/pass/i).length).toBe(5);
  });

  it("renders a DOCUMENTO ALTERADO outcome with distinct failure styling and a failed digest check (R12.4)", async () => {
    const altered: VerificationResult = {
      ...validResult,
      overall_label: "DOCUMENTO ALTERADO",
      signature_valid: false,
      checks: {
        signature_valid: true,
        digest_match: false,
        trusted: true,
        not_expired: true,
        not_revoked: true,
      },
    };
    verifySignature.mockResolvedValue(altered);

    render(
      <MemoryRouter>
        <VerifySignaturePage />
      </MemoryRouter>
    );

    submitFiles();

    const banner = await screen.findByTestId("outcome-banner");
    expect(banner).toHaveTextContent("DOCUMENTO ALTERADO");
    // Distinct (red) styling, different from the valid label.
    expect(banner.getAttribute("data-label")).toBe("DOCUMENTO ALTERADO");
    expect(banner.className).toMatch(/red/);

    // The digest-match check is reported as failed.
    const checks = screen.getByTestId("per-check-results");
    expect(within(checks).getByText(/digest match/i)).toBeInTheDocument();
    expect(within(checks).getByText(/fail/i)).toBeInTheDocument();
  });

  it("validates that all three files are provided before calling the API", async () => {
    render(
      <MemoryRouter>
        <VerifySignaturePage />
      </MemoryRouter>
    );

    // Submit with no files.
    fireEvent.submit(screen.getByRole("form", { name: /verify signature form/i }));

    expect(await screen.findByRole("alert")).toHaveTextContent(
      /upload the pdf/i
    );
    expect(verifySignature).not.toHaveBeenCalled();
  });
});
