/**
 * Route guards enforcing authentication and the admin-only area (R3, R17.1).
 *
 * `RequireAuth` redirects unauthenticated visitors to the login page and
 * remembers the attempted path. `RequireAdmin` additionally keeps non-admins
 * out of the Administration route, mirroring the server-side RBAC.
 */
import { Navigate, Outlet, useLocation } from "react-router-dom";
import { useAuth } from "./AuthContext";

export function RequireAuth() {
  const { isAuthenticated } = useAuth();
  const location = useLocation();
  if (!isAuthenticated) {
    return <Navigate to="/login" replace state={{ from: location }} />;
  }
  return <Outlet />;
}

export function RequireAdmin() {
  const { isAdmin } = useAuth();
  if (!isAdmin) {
    return <Navigate to="/dashboard" replace />;
  }
  return <Outlet />;
}
