import type { Config } from "tailwindcss";

// Wardvane tokens: a dark command-center palette, amber highlighter for
// cited evidence, and a severity scale that reads at a glance.
const config: Config = {
  content: ["./src/**/*.{js,ts,jsx,tsx,mdx}"],
  theme: {
    extend: {
      colors: {
        // Dark command-center palette. Token names are unchanged,
        // so every page picks it up: paper = page, surface = panel, ink = text.
        paper: "#04070C",
        surface: "#0A111C",
        raised: "#0F1928",
        ink: { DEFAULT: "#DCE6F2", soft: "#8FA3BA", faint: "#5D7089" },
        rule: { DEFAULT: "#1B2A3D", soft: "#121D2C" },
        marker: { DEFAULT: "#3D300A", strong: "#6B5310", edge: "#FBBF24" },
        verified: { DEFAULT: "#34D399", tint: "#06281D" },
        failed: { DEFAULT: "#FF5C6C", tint: "#2B0B10" },
        hud: { DEFAULT: "#22D3EE", dim: "#0E7490", glow: "#67E8F9", deep: "#082F3A" },
        sev: {
          critical: "#FF4D5E",
          high: "#FF8A3D",
          medium: "#FBBF24",
          low: "#38BDF8",
          info: "#8FA3BA",
        },
        focus: "#22D3EE",
      },
      fontFamily: {
        sans: ["'Public Sans Variable'", "ui-sans-serif", "system-ui", "sans-serif"],
        mono: ["'JetBrains Mono Variable'", "ui-monospace", "SFMono-Regular", "monospace"],
      },
      fontSize: {
        // 13 / 15 / 18 / 24 / 30 — a compact scale for a dense working tool
        xs: ["0.8125rem", { lineHeight: "1.25rem" }],
        sm: ["0.9375rem", { lineHeight: "1.5rem" }],
        base: ["0.9375rem", { lineHeight: "1.5rem" }],
        lg: ["1.125rem", { lineHeight: "1.625rem" }],
        xl: ["1.5rem", { lineHeight: "2rem" }],
        "2xl": ["1.875rem", { lineHeight: "2.375rem" }],
      },
      maxWidth: { page: "84rem" },
    },
  },
  plugins: [],
};
export default config;
