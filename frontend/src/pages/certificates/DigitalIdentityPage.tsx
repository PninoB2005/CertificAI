/**
 * My Digital Identity page (R4.1).
 *
 * Shows the authenticated user's name, email, role, and digital-identity
 * attributes. It refreshes from `GET /api/me` on mount so the view reflects the
 * server's current identity (which is embedded into issued certificates, R4.3),
 * and falls back to the auth-store user while that request is in flight.
 */
import { useCallback, useEffect, useState } from "react";
import { api, type ApiError } from "../../api/client";
import { useAuth } from "../../auth/AuthContext";
import type { User } from "../../auth/types";
import { AsyncBoundary } from "../../components/states";

function Field({ label, value }: { label: string; value: string }) {
  return (
    <div>
      <dt className="text-sm font-medium text-slate-500 dark:text-slate-400">
        {label}
      </dt>
      <dd className="mt-1 text-slate-900 dark:text-slate-100">{value}</dd>
    </div>
  );
}

export default function DigitalIdentityPage() {
  const { user: sessionUser } = useAuth();
  const [profile, setProfile] = useState<User | null>(sessionUser);
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState<string | null>(null);

  const load = useCallback(async () => {
    setLoading(true);
    setError(null);
    try {
      const { data } = await api.get<User>("/me");
      setProfile(data);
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
    <section className="space-y-6">
      <header>
        <h2 className="text-xl font-semibold text-slate-900 dark:text-slate-100">
          My Digital Identity
        </h2>
        <p className="mt-1 text-sm text-slate-600 dark:text-slate-400">
          These attributes are embedded into the certificates the CA issues to
          you.
        </p>
      </header>

      <AsyncBoundary loading={loading} error={error} onRetry={load}>
        {profile && (
          <div className="rounded-lg border border-slate-200 bg-white p-6 shadow-sm dark:border-slate-700 dark:bg-slate-800">
            <dl className="grid grid-cols-1 gap-6 sm:grid-cols-2">
              <Field label="Name" value={profile.name} />
              <Field label="Email" value={profile.email} />
              <Field
                label="Role"
                value={profile.role === "admin" ? "Administrator" : "User"}
              />
              <Field
                label="Common name"
                value={profile.identity.common_name ?? profile.name}
              />
              <Field
                label="Organization"
                value={profile.identity.organization ?? "—"}
              />
              <Field
                label="Country"
                value={profile.identity.country ?? "—"}
              />
            </dl>
          </div>
        )}
      </AsyncBoundary>
    </section>
  );
}
