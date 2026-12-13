/**
 * Role-aware Dashboard page (R14, R15).
 *
 * The single `/dashboard` route renders the ADMIN dashboard for administrators
 * (R14) and the USER dashboard for everyone else (R15). The split is driven by
 * the auth context's `isAdmin` flag (the same flag that gates the sidebar and
 * the Administration route), so the right dashboard — and only its data fetch —
 * mounts for the signed-in role.
 */
import { useAuth } from "../../auth/AuthContext";
import AdminDashboard from "./AdminDashboard";
import UserDashboard from "./UserDashboard";

export default function DashboardPage() {
  const { isAdmin } = useAuth();
  return isAdmin ? <AdminDashboard /> : <UserDashboard />;
}
