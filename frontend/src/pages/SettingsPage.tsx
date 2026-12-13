/**
 * Settings page (R4.1, R4.2, R17.3).
 *
 * Three self-contained sections:
 *
 *  1. Appearance (R17.3) — a light/dark selector wired to the shared
 *     `ThemeContext`. Picking a mode calls `setTheme`, which flips the `dark`
 *     class on `<html>` (Tailwind's class strategy) and persists the choice, so
 *     every `dark:` utility across the app responds immediately.
 *
 *  2. Profile (R4.1/R4.2) — loads the authenticated user's profile from
 *     `GET /api/me` and lets them edit the fields the backend treats as
 *     editable (display name and the three digital-identity attributes), then
 *     saves via `PATCH /api/me`. Email and role are shown read-only because the
 *     backend `ProfileUpdate` schema does not accept them. The form carries
 *     explicit loading, error, and success states (R17.4).
 *
 *  3. Key download reminders — reminds the user that an encrypted private key
 *     is shown only once, at issuance, and must be saved then (it is never
 *     persisted server-side and cannot be re-downloaded, R6.3). A client-side
 *     toggle (persisted to `localStorage`) lets the user opt out of the extra
 *     reminder on the request flow; it is purely a UI preference.
 */
import {
  useCallback,
  useEffect,
  useState,
  type FormEvent,
} from "react";
import {
  Palette,
  UserCog,
  KeyRound,
  Moon,
  Sun,
  Check,
} from "lucide-react";
import type { ApiError } from "../api/client";
import { getProfile, updateProfile } from "../api/profile";
import { useAuth } from "../auth/AuthContext";
import type { User } from "../auth/types";
import { useTheme, type Theme } from "../theme/ThemeContext";
import { AsyncBoundary, ErrorState } from "../components/states";

/** localStorage key for the client-side key-reminder preference. */
export const KEY_REMINDER_STORAGE_KEY = "certificai.keyReminders";

/** Read the persisted key-reminder preference; defaults to enabled. */
function readKeyReminderPref(): boolean {
  try {
    // Only an explicit "off" disables it; anything else (incl. missing) is on.
    return localStorage.getItem(KEY_REMINDER_STORAGE_KEY) !== "off";
  } catch {
    return true;
  }
}

/** Shared card shell so every settings section looks consistent. */
function SettingsCard({
  icon: Icon,
  title,
  description,
  children,
}: {
  icon: typeof Palette;
  title: string;
  description: string;
  children: React.ReactNode;
}) {
  return (
    <section className="rounded-lg border border-slate-200 bg-white p-6 shadow-sm dark:border-slate-700 dark:bg-slate-800">
      <header className="flex items-start gap-3">
        <Icon
          className="mt-0.5 h-5 w-5 shrink-0 text-indigo-600 dark:text-indigo-400"
          aria-hidden="true"
        />
        <div>
          <h3 className="text-lg font-semibold text-slate-900 dark:text-slate-100">
            {title}
          </h3>
          <p className="mt-1 text-sm text-slate-600 dark:text-slate-400">
            {description}
          </p>
        </div>
      </header>
      <div className="mt-4">{children}</div>
    </section>
  );
}

/** Appearance section: light/dark selector wired to the theme context (R17.3). */
function AppearanceSection() {
  const { theme, setTheme } = useTheme();

  const options: { value: Theme; label: string; icon: typeof Sun }[] = [
    { value: "light", label: "Light", icon: Sun },
    { value: "dark", label: "Dark", icon: Moon },
  ];

  return (
    <SettingsCard
      icon={Palette}
      title="Appearance"
      description="Choose how CertificAI looks. Your choice is saved on this device."
    >
      <div
        role="radiogroup"
        aria-label="Theme"
        className="flex flex-wrap gap-3"
      >
        {options.map(({ value, label, icon: Icon }) => {
          const selected = theme === value;
          return (
            <button
              key={value}
              type="button"
              role="radio"
              aria-checked={selected}
              data-testid={`theme-option-${value}`}
              onClick={() => setTheme(value)}
              className={[
                "inline-flex items-center gap-2 rounded-md border px-4 py-2 text-sm font-medium transition",
                selected
                  ? "border-indigo-500 bg-indigo-50 text-indigo-700 dark:border-indigo-400 dark:bg-indigo-950 dark:text-indigo-200"
                  : "border-slate-300 text-slate-700 hover:bg-slate-50 dark:border-slate-600 dark:text-slate-300 dark:hover:bg-slate-700",
              ].join(" ")}
            >
              <Icon className="h-4 w-4" aria-hidden="true" />
              {label}
              {selected && (
                <Check className="h-4 w-4" aria-hidden="true" />
              )}
            </button>
          );
        })}
      </div>
    </SettingsCard>
  );
}

/** Labelled read-only profile field. */
function ReadOnlyField({ label, value }: { label: string; value: string }) {
  return (
    <div>
      <dt className="text-sm font-medium text-slate-500 dark:text-slate-400">
        {label}
      </dt>
      <dd className="mt-1 text-slate-900 dark:text-slate-100">{value}</dd>
    </div>
  );
}

/** Labelled text input for an editable profile field. */
function TextField({
  name,
  label,
  value,
  onChange,
  placeholder,
  maxLength,
}: {
  name: string;
  label: string;
  value: string;
  onChange: (next: string) => void;
  placeholder?: string;
  maxLength?: number;
}) {
  const id = `profile-${name}`;
  return (
    <div>
      <label
        htmlFor={id}
        className="block text-sm font-medium text-slate-700 dark:text-slate-300"
      >
        {label}
      </label>
      <input
        id={id}
        name={name}
        type="text"
        value={value}
        placeholder={placeholder}
        maxLength={maxLength}
        onChange={(e) => onChange(e.target.value)}
        className="mt-1 w-full rounded-md border border-slate-300 bg-white px-3 py-2 text-slate-900 shadow-sm focus:border-indigo-500 focus:outline-none focus:ring-1 focus:ring-indigo-500 dark:border-slate-600 dark:bg-slate-900 dark:text-slate-100"
      />
    </div>
  );
}

/** The editable profile form, shown once the profile has loaded. */
function ProfileForm({
  profile,
  onSaved,
}: {
  profile: User;
  onSaved: (updated: User) => void;
}) {
  const [name, setName] = useState(profile.name);
  const [commonName, setCommonName] = useState(
    profile.identity.common_name ?? ""
  );
  const [organization, setOrganization] = useState(
    profile.identity.organization ?? ""
  );
  const [country, setCountry] = useState(profile.identity.country ?? "");

  const [saving, setSaving] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const [saved, setSaved] = useState(false);

  const handleSubmit = async (e: FormEvent) => {
    e.preventDefault();
    setSaving(true);
    setError(null);
    setSaved(false);
    try {
      // Send empty optional identity fields as null so they can be cleared.
      const updated = await updateProfile({
        name: name.trim(),
        identity_common_name: commonName.trim() || null,
        identity_organization: organization.trim() || null,
        identity_country: country.trim() || null,
      });
      onSaved(updated);
      setSaved(true);
    } catch (err) {
      setError((err as ApiError).message);
    } finally {
      setSaving(false);
    }
  };

  return (
    <form
      aria-label="Profile form"
      onSubmit={handleSubmit}
      className="space-y-5"
    >
      <dl className="grid grid-cols-1 gap-5 sm:grid-cols-2">
        <ReadOnlyField label="Email" value={profile.email} />
        <ReadOnlyField
          label="Role"
          value={profile.role === "admin" ? "Administrator" : "User"}
        />
      </dl>

      <div className="grid grid-cols-1 gap-5 sm:grid-cols-2">
        <TextField
          name="name"
          label="Name"
          value={name}
          onChange={setName}
          maxLength={255}
        />
        <TextField
          name="identity_common_name"
          label="Common name"
          value={commonName}
          onChange={setCommonName}
          placeholder={profile.name}
          maxLength={255}
        />
        <TextField
          name="identity_organization"
          label="Organization"
          value={organization}
          onChange={setOrganization}
          maxLength={255}
        />
        <TextField
          name="identity_country"
          label="Country (2-letter code)"
          value={country}
          onChange={(next) => setCountry(next.toUpperCase())}
          placeholder="CO"
          maxLength={2}
        />
      </div>

      {error && <ErrorState message={error} />}

      {saved && !error && (
        <p
          role="status"
          data-testid="profile-saved"
          className="flex items-center gap-2 rounded-md border border-green-300 bg-green-50 p-3 text-sm text-green-800 dark:border-green-800 dark:bg-green-950 dark:text-green-200"
        >
          <Check className="h-4 w-4 shrink-0" aria-hidden="true" />
          Your profile has been saved.
        </p>
      )}

      <div className="flex items-center gap-3">
        <button
          type="submit"
          disabled={saving}
          className="inline-flex items-center gap-2 rounded-md bg-indigo-600 px-4 py-2 text-sm font-medium text-white hover:bg-indigo-700 disabled:cursor-not-allowed disabled:opacity-60"
        >
          {saving ? "Saving…" : "Save changes"}
        </button>
      </div>
    </form>
  );
}

/** Profile section: load from GET /me, edit + save via PATCH /me (R4.1/R4.2). */
function ProfileSection() {
  const { user: sessionUser } = useAuth();
  const [profile, setProfile] = useState<User | null>(sessionUser);
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState<string | null>(null);

  const load = useCallback(async () => {
    setLoading(true);
    setError(null);
    try {
      setProfile(await getProfile());
    } catch (err) {
      setError((err as ApiError).message);
    } finally {
      setLoading(false);
    }
  }, []);

  useEffect(() => {
    void load();
  }, [load]);

  return (
    <SettingsCard
      icon={UserCog}
      title="Profile"
      description="Your display name and the digital-identity attributes embedded into the certificates the CA issues to you."
    >
      <AsyncBoundary loading={loading} error={error} onRetry={load}>
        {profile && (
          <ProfileForm
            // Key only on the account id so a profile reload for a different
            // user resets the inputs, while a save (same id) keeps the form
            // mounted so its success state survives. The form already holds the
            // edited values, which match what was just persisted.
            key={profile.id}
            profile={profile}
            onSaved={setProfile}
          />
        )}
      </AsyncBoundary>
    </SettingsCard>
  );
}

/** Key download reminders section: one-time key warning + opt-out toggle. */
function KeyRemindersSection() {
  const [reminders, setReminders] = useState<boolean>(() =>
    readKeyReminderPref()
  );

  const toggle = useCallback(() => {
    setReminders((prev) => {
      const next = !prev;
      try {
        localStorage.setItem(KEY_REMINDER_STORAGE_KEY, next ? "on" : "off");
      } catch {
        // Ignore storage errors; the preference is best-effort only.
      }
      return next;
    });
  }, []);

  return (
    <SettingsCard
      icon={KeyRound}
      title="Key download reminders"
      description="How CertificAI handles your private keys."
    >
      <div className="space-y-4">
        <div
          role="note"
          data-testid="key-reminder-notice"
          className="rounded-md border border-amber-300 bg-amber-50 p-4 text-sm text-amber-900 dark:border-amber-800 dark:bg-amber-950 dark:text-amber-200"
        >
          <p className="font-medium">Save your encrypted private key at issuance.</p>
          <p className="mt-1">
            When you request a certificate, the encrypted private key is shown{" "}
            <strong>only once</strong>. CertificAI never stores it and cannot
            send it again, so download and keep it somewhere safe right away. If
            you lose it, you must request a new certificate.
          </p>
        </div>

        <label className="flex items-center justify-between gap-4">
          <span className="text-sm text-slate-700 dark:text-slate-300">
            Show an extra reminder before I download a new key
          </span>
          <button
            type="button"
            role="switch"
            aria-checked={reminders}
            aria-label="Show key download reminders"
            data-testid="key-reminder-toggle"
            onClick={toggle}
            className={[
              "relative inline-flex h-6 w-11 shrink-0 items-center rounded-full transition",
              reminders
                ? "bg-indigo-600"
                : "bg-slate-300 dark:bg-slate-600",
            ].join(" ")}
          >
            <span
              className={[
                "inline-block h-4 w-4 transform rounded-full bg-white transition",
                reminders ? "translate-x-6" : "translate-x-1",
              ].join(" ")}
            />
          </button>
        </label>
      </div>
    </SettingsCard>
  );
}

export default function SettingsPage() {
  return (
    <section className="space-y-6">
      <header>
        <h2 className="text-xl font-semibold text-slate-900 dark:text-slate-100">
          Settings
        </h2>
        <p className="mt-1 text-sm text-slate-600 dark:text-slate-400">
          Manage your appearance, profile, and key-handling preferences.
        </p>
      </header>

      <AppearanceSection />
      <ProfileSection />
      <KeyRemindersSection />
    </section>
  );
}
