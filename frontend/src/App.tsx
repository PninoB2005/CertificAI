/**
 * Root application component: providers + router (R17 app shell).
 *
 * Composes the theme and auth providers around the route table and mounts it
 * in a `BrowserRouter`. The route table itself lives in {@link AppRoutes} so it
 * can also be mounted in a `MemoryRouter` under test.
 */
import { BrowserRouter } from "react-router-dom";
import { ThemeProvider } from "./theme/ThemeContext";
import { AuthProvider } from "./auth/AuthContext";
import { AppRoutes } from "./AppRoutes";

export default function App() {
  return (
    <ThemeProvider>
      <AuthProvider>
        <BrowserRouter>
          <AppRoutes />
        </BrowserRouter>
      </AuthProvider>
    </ThemeProvider>
  );
}
