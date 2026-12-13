/** Theme toggle button that flips light/dark (R17.3). */
import { Moon, Sun } from "lucide-react";
import { useTheme } from "../theme/ThemeContext";

export function ThemeToggle() {
  const { theme, toggleTheme } = useTheme();
  const nextIsDark = theme === "light";
  return (
    <button
      type="button"
      onClick={toggleTheme}
      aria-label={nextIsDark ? "Switch to dark mode" : "Switch to light mode"}
      aria-pressed={theme === "dark"}
      className="rounded-md p-2 text-slate-600 hover:bg-slate-100 dark:text-slate-300 dark:hover:bg-slate-700"
    >
      {theme === "dark" ? (
        <Sun className="h-5 w-5" aria-hidden="true" />
      ) : (
        <Moon className="h-5 w-5" aria-hidden="true" />
      )}
    </button>
  );
}
