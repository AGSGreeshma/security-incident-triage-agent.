import type { Config } from "tailwindcss";

/**
 * One scale, reused. The console is read at 1280px on a second monitor in a
 * lit room, so the palette is a cool dark neutral with deliberately few
 * accents: anything coloured here is carrying meaning.
 */
const config: Config = {
  content: ["./src/**/*.{ts,tsx}"],
  theme: {
    extend: {
      colors: {
        ink: {
          950: "#0b0f14",
          900: "#111720",
          850: "#161d28",
          800: "#1c2533",
          700: "#273243",
          600: "#3a4760",
          500: "#5a6981",
          400: "#8694a8",
          300: "#b3bece",
          200: "#d6dde7",
          100: "#eef2f7",
        },
        signal: {
          critical: "#ff7a7a",
          high: "#ffa552",
          medium: "#ffd666",
          low: "#8bd4a8",
          info: "#7cc4ff",
        },
      },
      fontFamily: {
        sans: ["ui-sans-serif", "system-ui", "Segoe UI", "Inter", "sans-serif"],
        mono: ["ui-monospace", "Cascadia Mono", "Consolas", "monospace"],
      },
      boxShadow: {
        panel: "0 1px 0 0 rgba(255,255,255,0.04) inset, 0 8px 24px -16px rgba(0,0,0,0.9)",
      },
    },
  },
  plugins: [],
};

export default config;
