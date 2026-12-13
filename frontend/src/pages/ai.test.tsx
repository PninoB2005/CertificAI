/**
 * Tests for the Artificial Intelligence page (task 28, R13.5).
 *
 * Covers:
 *  - Rendering a list of AI alerts, each with a colored risk badge
 *    (medium=amber, high=red), the human-readable explanation, the contributing
 *    features rendered readably, the request id, and the created timestamp.
 *  - The empty state when the backend returns no alerts.
 *  - The error state (e.g. a 403 for a non-admin, surfaced as an `ApiError`),
 *    confirming the page degrades gracefully without leaking data.
 *
 * The AI API module is mocked so the page receives controlled data without
 * touching Axios or the network.
 */
import { afterEach, describe, expect, it, vi } from "vitest";
import {
  cleanup,
  render,
  screen,
  waitFor,
  within,
} from "@testing-library/react";
import { MemoryRouter } from "react-router-dom";
import type { AiAlert } from "../api/ai";

// Mock the AI API module (keep real types/helpers via importActual).
vi.mock("../api/ai", async () => {
  const actual = await vi.importActual<typeof import("../api/ai")>("../api/ai");
  return {
    ...actual,
    listAiAlerts: vi.fn(),
  };
});

import * as aiApi from "../api/ai";
import ArtificialIntelligencePage from "./ArtificialIntelligencePage";

const listAiAlerts = vi.mocked(aiApi.listAiAlerts);

function makeAlert(overrides: Partial<AiAlert> = {}): AiAlert {
  return {
    id: 1,
    request_id: 42,
    risk_level: "medium",
    explanation: "Multiple requests from the same user in a short window.",
    features: {
      request_count_window: 5,
      hour_of_day: 3,
      distinct_ips: 2,
    },
    created_at: "2024-06-01T12:00:00Z",
    ...overrides,
  };
}

function renderPage() {
  return render(
    <MemoryRouter>
      <ArtificialIntelligencePage />
    </MemoryRouter>
  );
}

afterEach(() => {
  cleanup();
  vi.clearAllMocks();
});

describe("Artificial Intelligence page (R13.5)", () => {
  it("renders a list of alerts with risk badges, explanation, and features", async () => {
    const medium = makeAlert({
      id: 1,
      request_id: 42,
      risk_level: "medium",
      explanation: "Burst of requests detected.",
      features: { request_count_window: 5, distinct_ips: 2 },
    });
    const high = makeAlert({
      id: 2,
      request_id: 43,
      risk_level: "high",
      explanation: "Anomalous feature profile for this account.",
      features: { anomaly_score: 0.871, off_hours: true },
    });
    listAiAlerts.mockResolvedValue([medium, high]);

    renderPage();

    // Both alert cards render once loading resolves.
    const cards = await screen.findAllByTestId("ai-alert");
    expect(cards).toHaveLength(2);

    // Risk badges: medium (amber) and high (red), distinctly styled.
    const mediumBadge = screen.getByTestId("risk-badge-medium");
    const highBadge = screen.getByTestId("risk-badge-high");
    expect(mediumBadge).toHaveTextContent(/medium/i);
    expect(mediumBadge.className).toMatch(/amber/);
    expect(highBadge).toHaveTextContent(/high/i);
    expect(highBadge.className).toMatch(/red/);

    // Explanations are shown.
    expect(screen.getByText("Burst of requests detected.")).toBeInTheDocument();
    expect(
      screen.getByText("Anomalous feature profile for this account.")
    ).toBeInTheDocument();

    // Request ids and the features are rendered readably.
    const mediumCard = cards[0];
    expect(mediumCard).toHaveTextContent(/request 42/i);
    const mediumFeatures = within(mediumCard).getByTestId("alert-features");
    // snake_case keys are humanized; values rendered alongside.
    expect(mediumFeatures).toHaveTextContent(/Request Count Window/i);
    expect(mediumFeatures).toHaveTextContent("5");
    expect(mediumFeatures).toHaveTextContent(/Distinct Ips/i);

    // The high-risk card renders a rounded float and a boolean as yes/no.
    const highCard = cards[1];
    const highFeatures = within(highCard).getByTestId("alert-features");
    expect(highFeatures).toHaveTextContent("0.871");
    expect(highFeatures).toHaveTextContent(/Off Hours/i);
    // The boolean value is rendered as "yes" in its own <dd> cell.
    expect(within(highFeatures).getByText("yes")).toBeInTheDocument();
  });

  it("shows the empty state when there are no alerts", async () => {
    listAiAlerts.mockResolvedValue([]);

    renderPage();

    expect(await screen.findByTestId("ai-empty")).toHaveTextContent(
      /no ai alerts yet/i
    );
    expect(screen.queryByTestId("ai-alert")).not.toBeInTheDocument();
  });

  it("renders the error state when the API fails (e.g. 403 for a non-admin)", async () => {
    listAiAlerts.mockRejectedValue({
      status: 403,
      message: "You are not allowed to perform this action.",
    });

    renderPage();

    const alert = await screen.findByRole("alert");
    expect(alert).toHaveTextContent(/not allowed/i);
    // No alert cards and no empty-state message leak through on error.
    expect(screen.queryByTestId("ai-alert")).not.toBeInTheDocument();
    expect(screen.queryByTestId("ai-empty")).not.toBeInTheDocument();
  });

  it("surfaces a loading state before the alerts resolve", async () => {
    let resolve!: (value: AiAlert[]) => void;
    listAiAlerts.mockReturnValue(
      new Promise<AiAlert[]>((r) => {
        resolve = r;
      })
    );

    renderPage();

    expect(screen.getByTestId("loading-state")).toBeInTheDocument();

    resolve([makeAlert()]);
    await waitFor(() =>
      expect(screen.queryByTestId("loading-state")).not.toBeInTheDocument()
    );
    expect(await screen.findByTestId("ai-alert")).toBeInTheDocument();
  });
});
