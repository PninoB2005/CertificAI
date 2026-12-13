/**
 * Tests for the Settings page (task 31, R4.1 / R4.2 / R17.3).
 *
 * Covers the three sections:
 *  - Appearance (R17.3): selecting Dark toggles the theme, which flips the
 *    `dark` class on `<html>` via the shared ThemeContext.
 *  - Profile (R4.1/R4.2): the form loads from `GET /api/me`, editing a field and
 *    submitting calls `PATCH /api/me` with the editable fields, and a success
 *    state is shown afterwards.
 *  - Key download reminders: the one-time-key notice renders, and the opt-out
 *    toggle persists its state to localStorage.
 *
 * The profile API module is mocked so the page receives controlled data without
 * touching Axios or the network. The page is rendered inside the real
 * ThemeProvider + AuthProvider so the theme + session hooks behave as in the app.
 */
import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";
import {
  cleanup,
  fireEvent,
  render,
  screen,
  waitFor,
} from "@testing-library/react";
import { MemoryRouter } from "react-router-dom";
import type { User } from "../auth/types";

// Mock the profile API module (keep real helpers/types via importActual).
vi.mock("../api/profile", async () => {
  const actual = await vi.importActual<typeof import("../api/profile")>(
    "../api/profile"
  );
  return {
    ...actual,
    getProfile: vi.fn(),
    updateProfile: vi.fn(),
  };
});

import * as profileApi from "../api/profile";
import { ThemeProvider } from "../theme/ThemeContext";
import { AuthProvider } from "../auth/AuthContext";
import SettingsPage, { KEY_REMINDER_STORAGE_KEY } from "./SettingsPage";

const getProfile = vi.mocked(profileApi.getProfile);
const updateProfile = vi.mocked(profileApi.updateProfile);

function makeUser(overrides: Partial<User> = {}): User {
  return {
    id: 1,
    email: "ada@example.com",
    name: "Ada Lovelace",
    role: "user",
    identity: {
      common_name: "Ada Lovelace",
      organization: "CertificAI",
      country: "CO",
    },
    ...overrides,
  };
}

function renderPage() {
  return render(
    <ThemeProvider>
      <AuthProvider>
        <MemoryRouter>
          <SettingsPage />
        </MemoryRouter>
      </AuthProvider>
    </ThemeProvider>
  );
}

beforeEach(() => {
  localStorage.clear();
  document.documentElement.classList.remove("dark");
});

afterEach(() => {
  cleanup();
  vi.clearAllMocks();
});

describe("Settings page — Appearance (R17.3)", () => {
  it("selecting Dark switches the theme and adds the `dark` class to <html>", async () => {
    getProfile.mockResolvedValue(makeUser());
    renderPage();

    // Starts in light mode.
    expect(document.documentElement.classList.contains("dark")).toBe(false);
    const darkOption = screen.getByTestId("theme-option-dark");
    const lightOption = screen.getByTestId("theme-option-light");
    expect(lightOption).toHaveAttribute("aria-checked", "true");
    expect(darkOption).toHaveAttribute("aria-checked", "false");

    fireEvent.click(darkOption);

    await waitFor(() =>
      expect(document.documentElement.classList.contains("dark")).toBe(true)
    );
    expect(darkOption).toHaveAttribute("aria-checked", "true");

    // Switching back to light removes the class.
    fireEvent.click(lightOption);
    await waitFor(() =>
      expect(document.documentElement.classList.contains("dark")).toBe(false)
    );
  });
});

describe("Settings page — Profile (R4.1/R4.2)", () => {
  it("loads the profile from GET /me and shows read-only email + role", async () => {
    getProfile.mockResolvedValue(
      makeUser({ email: "grace@navy.mil", role: "admin" })
    );
    renderPage();

    await screen.findByLabelText("Profile form");
    expect(getProfile).toHaveBeenCalledTimes(1);
    expect(screen.getByText("grace@navy.mil")).toBeInTheDocument();
    expect(screen.getByText("Administrator")).toBeInTheDocument();
  });

  it("editing a field and saving calls PATCH /me with the editable fields and shows a success state", async () => {
    const original = makeUser();
    getProfile.mockResolvedValue(original);
    updateProfile.mockResolvedValue(
      makeUser({ name: "Ada B. Lovelace" })
    );
    renderPage();

    await screen.findByLabelText("Profile form");

    const nameInput = screen.getByLabelText("Name") as HTMLInputElement;
    expect(nameInput.value).toBe("Ada Lovelace");
    fireEvent.change(nameInput, { target: { value: "Ada B. Lovelace" } });

    fireEvent.submit(screen.getByRole("form", { name: /profile form/i }));

    await waitFor(() => expect(updateProfile).toHaveBeenCalledTimes(1));
    expect(updateProfile).toHaveBeenCalledWith({
      name: "Ada B. Lovelace",
      identity_common_name: "Ada Lovelace",
      identity_organization: "CertificAI",
      identity_country: "CO",
    });

    // Success state is shown.
    expect(await screen.findByTestId("profile-saved")).toHaveTextContent(
      /saved/i
    );
  });

  it("surfaces an error when the save fails and shows no success state", async () => {
    getProfile.mockResolvedValue(makeUser());
    updateProfile.mockRejectedValue({
      status: 422,
      message: "Some of the submitted data is invalid.",
    });
    renderPage();

    await screen.findByLabelText("Profile form");
    fireEvent.submit(screen.getByRole("form", { name: /profile form/i }));

    expect(await screen.findByRole("alert")).toHaveTextContent(/invalid/i);
    expect(screen.queryByTestId("profile-saved")).not.toBeInTheDocument();
  });

  it("renders the error state when the profile fails to load", async () => {
    getProfile.mockRejectedValue({
      status: 401,
      message: "Your session is invalid or has expired.",
    });
    renderPage();

    expect(await screen.findByRole("alert")).toHaveTextContent(/session/i);
    expect(
      screen.queryByRole("form", { name: /profile form/i })
    ).not.toBeInTheDocument();
  });
});

describe("Settings page — Key download reminders", () => {
  it("renders the one-time-key notice", async () => {
    getProfile.mockResolvedValue(makeUser());
    renderPage();
    // Let the async profile load settle so no state update escapes act().
    await screen.findByLabelText("Profile form");

    const notice = screen.getByTestId("key-reminder-notice");
    expect(notice).toHaveTextContent(/only once/i);
    expect(notice).toHaveTextContent(/never stores it/i);
  });

  it("toggling the reminder switch persists the preference to localStorage", async () => {
    getProfile.mockResolvedValue(makeUser());
    renderPage();
    await screen.findByLabelText("Profile form");

    const toggle = screen.getByTestId("key-reminder-toggle");
    // Defaults to on.
    expect(toggle).toHaveAttribute("aria-checked", "true");

    fireEvent.click(toggle);
    expect(toggle).toHaveAttribute("aria-checked", "false");
    expect(localStorage.getItem(KEY_REMINDER_STORAGE_KEY)).toBe("off");

    fireEvent.click(toggle);
    expect(toggle).toHaveAttribute("aria-checked", "true");
    expect(localStorage.getItem(KEY_REMINDER_STORAGE_KEY)).toBe("on");
  });
});
