/** @type {import('tailwindcss').Config} */
export default {
  // `class` strategy drives the light/dark theme toggle (R17.3).
  darkMode: "class",
  content: ["./index.html", "./src/**/*.{ts,tsx}"],
  theme: {
    extend: {},
  },
  plugins: [],
};
