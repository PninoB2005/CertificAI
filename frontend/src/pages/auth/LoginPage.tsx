/**
 * Login page wired to `POST /api/auth/login` via the auth store.
 *
 * Shows a loading state while the request is in flight and an error state on
 * failure (R17.4). On success the auth store stores the token and the route
 * guard redirects into the app.
 */
import { useState, type FormEvent } from "react";
import { Link, useLocation, useNavigate } from "react-router-dom";
import { useAuth } from "../../auth/AuthContext";
import type { ApiError } from "../../api/client";
import { ErrorState, LoadingState } from "../../components/states";

interface RedirectState {
  from?: { pathname: string };
}

export default function LoginPage() {
  const { login } = useAuth();
  const navigate = useNavigate();
  const location = useLocation();
  const [email, setEmail] = useState("");
  const [password, setPassword] = useState("");
  const [loading, setLoading] = useState(false);
  const [error, setError] = useState<string | null>(null);

  const redirectTo =
    (location.state as RedirectState | null)?.from?.pathname ?? "/dashboard";

  async function handleSubmit(event: FormEvent) {
    event.preventDefault();
    setLoading(true);
    setError(null);
    try {
      await login(email, password);
      navigate(redirectTo, { replace: true });
    } catch (err) {
      setError((err as ApiError).message);
    } finally {
      setLoading(false);
    }
  }

  return (
    <main className="flex min-h-screen items-center justify-center bg-slate-50 p-4 dark:bg-slate-900">
      <form
        onSubmit={handleSubmit}
        className="w-full max-w-sm space-y-4 rounded-lg bg-white p-6 shadow dark:bg-slate-800"
        aria-label="Login form"
      >
        <h1 className="text-2xl font-semibold text-slate-900 dark:text-slate-100">
          Sign in to CertificAI
        </h1>

        <label className="block text-sm">
          <span className="text-slate-700 dark:text-slate-300">Email</span>
          <input
            type="email"
            name="email"
            required
            value={email}
            onChange={(e) => setEmail(e.target.value)}
            className="mt-1 w-full rounded border border-slate-300 bg-white p-2 text-slate-900 dark:border-slate-600 dark:bg-slate-700 dark:text-slate-100"
          />
        </label>

        <label className="block text-sm">
          <span className="text-slate-700 dark:text-slate-300">Password</span>
          <input
            type="password"
            name="password"
            required
            value={password}
            onChange={(e) => setPassword(e.target.value)}
            className="mt-1 w-full rounded border border-slate-300 bg-white p-2 text-slate-900 dark:border-slate-600 dark:bg-slate-700 dark:text-slate-100"
          />
        </label>

        {error && <ErrorState message={error} />}
        {loading && <LoadingState label="Signing in…" />}

        <button
          type="submit"
          disabled={loading}
          className="w-full rounded bg-indigo-600 p-2 font-medium text-white hover:bg-indigo-500 disabled:opacity-60"
        >
          Sign in
        </button>

        <p className="text-center text-sm text-slate-600 dark:text-slate-400">
          No account?{" "}
          <Link to="/register" className="font-medium text-indigo-600">
            Create one
          </Link>
        </p>
      </form>
    </main>
  );
}
