/**
 * Administrator dashboard (R14).
 *
 * Renders at-a-glance platform metrics for an admin:
 *  - Eight stat cards: total users, certificates issued, valid, expired,
 *    revoked, documents signed, documents verified, and security alerts (R14.1).
 *  - Four Recharts charts: certificate issuance over time (line), distribution
 *    by status (bar), signing activity (bar), and AI alerts over time (line)
 *    (R14.2).
 *  - A recent-activity feed sourced from the audit log (R14.3).
 *
 * Data comes from `GET /api/dashboard/admin` via the centralized
 * `getAdminDashboard()` helper. Loading, error (e.g. a 403 surfaced as an
 * `ApiError`), and empty-chart states are all handled through the shared
 * `AsyncBoundary` (R17.4). Chart colors read from Tailwind's palette so they
 * work in both themes.
 */
import { useCallback, useEffect, useState } from "react";
import {
  Users,
  FileBadge,
  ShieldCheck,
  CalendarX2,
  Ban,
  PenLine,
  SearchCheck,
  ShieldAlert,
} from "lucide-react";
import {
  Bar,
  BarChart,
  CartesianGrid,
  Line,
  LineChart,
  ResponsiveContainer,
  Tooltip,
  XAxis,
  YAxis,
} from "recharts";
import {
  getAdminDashboard,
  type AdminDashboard as AdminDashboardData,
  type ChartPoint,
} from "../../api/dashboard";
import type { ApiError } from "../../api/client";
import { AsyncBoundary } from "../../components/states";
import { ActivityFeed, ChartCard, StatCard } from "./parts";

const LINE_COLOR = "#6366f1"; // indigo-500
const BAR_COLOR = "#0ea5e9"; // sky-500

/** Small helper: a chart body, or an empty-state line when there is no data. */
function ChartBody({
  points,
  children,
}: {
  points: ChartPoint[];
  children: React.ReactElement;
}) {
  if (points.length === 0) {
    return (
      <div className="flex h-full items-center justify-center text-sm text-slate-500 dark:text-slate-400">
        No data yet.
      </div>
    );
  }
  return <ResponsiveContainer width="100%" height="100%">{children}</ResponsiveContainer>;
}

export default function AdminDashboard() {
  const [data, setData] = useState<AdminDashboardData | null>(null);
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState<string | null>(null);

  const load = useCallback(async () => {
    setLoading(true);
    setError(null);
    try {
      setData(await getAdminDashboard());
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
          Dashboard
        </h2>
        <p className="mt-1 text-sm text-slate-600 dark:text-slate-400">
          Platform metrics across all users and certificates.
        </p>
      </header>

      <AsyncBoundary loading={loading} error={error} onRetry={load}>
        {data && (
          <>
            {/* Stat cards (R14.1) */}
            <div
              data-testid="admin-stat-cards"
              className="grid grid-cols-1 gap-4 sm:grid-cols-2 lg:grid-cols-4"
            >
              <StatCard
                testId="stat-total-users"
                label="Total users"
                value={data.counts.total_users}
                icon={Users}
              />
              <StatCard
                testId="stat-certificates-issued"
                label="Certificates issued"
                value={data.counts.certificates_issued}
                icon={FileBadge}
              />
              <StatCard
                testId="stat-valid-certificates"
                label="Valid certificates"
                value={data.counts.valid_certificates}
                icon={ShieldCheck}
              />
              <StatCard
                testId="stat-expired-certificates"
                label="Expired certificates"
                value={data.counts.expired_certificates}
                icon={CalendarX2}
              />
              <StatCard
                testId="stat-revoked-certificates"
                label="Revoked certificates"
                value={data.counts.revoked_certificates}
                icon={Ban}
              />
              <StatCard
                testId="stat-documents-signed"
                label="Documents signed"
                value={data.counts.documents_signed}
                icon={PenLine}
              />
              <StatCard
                testId="stat-documents-verified"
                label="Documents verified"
                value={data.counts.documents_verified}
                icon={SearchCheck}
              />
              <StatCard
                testId="stat-security-alerts"
                label="Security alerts"
                value={data.counts.security_alerts}
                icon={ShieldAlert}
              />
            </div>

            {/* Charts (R14.2) */}
            <div className="grid grid-cols-1 gap-4 lg:grid-cols-2">
              <ChartCard
                testId="chart-issuance"
                title="Certificate issuance over time"
              >
                <ChartBody points={data.charts.issuance_over_time}>
                  <LineChart data={data.charts.issuance_over_time}>
                    <CartesianGrid strokeDasharray="3 3" stroke="#e2e8f0" />
                    <XAxis dataKey="label" fontSize={11} />
                    <YAxis allowDecimals={false} fontSize={11} />
                    <Tooltip />
                    <Line
                      type="monotone"
                      dataKey="value"
                      stroke={LINE_COLOR}
                      strokeWidth={2}
                      dot={false}
                    />
                  </LineChart>
                </ChartBody>
              </ChartCard>

              <ChartCard
                testId="chart-distribution"
                title="Certificate distribution by status"
              >
                <ChartBody points={data.charts.distribution_by_status}>
                  <BarChart data={data.charts.distribution_by_status}>
                    <CartesianGrid strokeDasharray="3 3" stroke="#e2e8f0" />
                    <XAxis dataKey="label" fontSize={11} />
                    <YAxis allowDecimals={false} fontSize={11} />
                    <Tooltip />
                    <Bar dataKey="value" fill={BAR_COLOR} radius={[4, 4, 0, 0]} />
                  </BarChart>
                </ChartBody>
              </ChartCard>

              <ChartCard
                testId="chart-signing"
                title="Digital-signing activity"
              >
                <ChartBody points={data.charts.signing_activity}>
                  <BarChart data={data.charts.signing_activity}>
                    <CartesianGrid strokeDasharray="3 3" stroke="#e2e8f0" />
                    <XAxis dataKey="label" fontSize={11} />
                    <YAxis allowDecimals={false} fontSize={11} />
                    <Tooltip />
                    <Bar dataKey="value" fill={BAR_COLOR} radius={[4, 4, 0, 0]} />
                  </BarChart>
                </ChartBody>
              </ChartCard>

              <ChartCard testId="chart-ai-alerts" title="AI-generated alerts">
                <ChartBody points={data.charts.ai_alerts}>
                  <LineChart data={data.charts.ai_alerts}>
                    <CartesianGrid strokeDasharray="3 3" stroke="#e2e8f0" />
                    <XAxis dataKey="label" fontSize={11} />
                    <YAxis allowDecimals={false} fontSize={11} />
                    <Tooltip />
                    <Line
                      type="monotone"
                      dataKey="value"
                      stroke={LINE_COLOR}
                      strokeWidth={2}
                      dot={false}
                    />
                  </LineChart>
                </ChartBody>
              </ChartCard>
            </div>

            {/* Recent-activity feed from audit logs (R14.3) */}
            <ActivityFeed entries={data.recent_activity} />
          </>
        )}
      </AsyncBoundary>
    </section>
  );
}
