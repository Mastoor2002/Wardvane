import type { Config } from "tailwindcss";

// AEGIS-T "evidence room" tokens: cool paper, slate ink, highlighter for
// cited evidence, and a severity scale that reads at a glance.
const config: Config = {
  content: ["./src/**/*.{js,ts,jsx,tsx,mdx}"],
  theme: {
    extend: {
      colors: {
        paper: "#F4F6F8",
        surface: "#FFFFFF",
        ink: { DEFAULT: "#1D2939", soft: "#475467", faint: "#667085" },
        rule: { DEFAULT: "#D0D5DD", soft: "#EAECF0" },
        marker: { DEFAULT: "#FDE68A", strong: "#FACC15", edge: "#B45309" },
        verified: { DEFAULT: "#067647", tint: "#ECFDF3" },
        failed: { DEFAULT: "#B42318", tint: "#FEF3F2" },
        sev: {
          critical: "#B42318",
          high: "#C4320A",
          medium: "#B54708",
          low: "#1570EF",
          info: "#667085",
        },
        focus: "#1570EF",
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
