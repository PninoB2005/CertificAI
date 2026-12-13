/**
 * Route table for CertificAI (R17.1).
 *
 * Public auth routes (login/register) sit outside the shell. Everything else
 * is nested under `RequireAuth` + `AppLayout`, so the sidebar/top bar wrap
 * every page. The Administration route is additionally gated by `RequireAdmin`
 * so a non-admin who hand-types `/admin` is redirected (defense in depth atop
 * the hidden nav item). Defined as a `<Routes>` element so it can be mounted in
 * any router (BrowserRouter in the app, MemoryRouter in tests).
 */
import { Navigate, Route, Routes } from "react-router-dom";
import { AppLayout } from "./components/AppLayout";
import { RequireAdmin, RequireAuth } from "./auth/guards";
import LoginPage from "./pages/auth/LoginPage";
import RegisterPage from "./pages/auth/RegisterPage";
import {
  AdministrationPage,
  ArtificialIntelligencePage,
  CertificateDetailPage,
  CertificatesPage,
  DashboardPage,
  DigitalIdentityPage,
  HistoryPage,
  NotFoundPage,
  RequestCertificatePage,
  SettingsPage,
  SignDocumentPage,
  VerifySignaturePage,
} from "./pages";

export function AppRoutes() {
  return (
    <Routes>
      <Route path="/login" element={<LoginPage />} />
      <Route path="/register" element={<RegisterPage />} />

      <Route element={<RequireAuth />}>
        <Route element={<AppLayout />}>
          <Route index element={<Navigate to="/dashboard" replace />} />
          <Route path="/dashboard" element={<DashboardPage />} />
          <Route path="/identity" element={<DigitalIdentityPage />} />
          <Route path="/certificates" element={<CertificatesPage />} />
          <Route
            path="/certificates/request"
            element={<RequestCertificatePage />}
          />
          <Route
            path="/certificates/:id"
            element={<CertificateDetailPage />}
          />
          <Route path="/sign" element={<SignDocumentPage />} />
          <Route path="/verify" element={<VerifySignaturePage />} />
          <Route path="/history" element={<HistoryPage />} />
          <Route path="/ai" element={<ArtificialIntelligencePage />} />

          <Route element={<RequireAdmin />}>
            <Route path="/admin" element={<AdministrationPage />} />
          </Route>

          <Route path="/settings" element={<SettingsPage />} />
        </Route>
      </Route>

      <Route path="*" element={<NotFoundPage />} />
    </Routes>
  );
}
