import type { Config } from "tailwindcss";

export default {
  content: ["./index.html", "./src/**/*.{ts,tsx}"],
  theme: {
    extend: {
      colors: {
        canvas: "#FAFBFD",
        z8: {
          50: "#EBF5FB",
          100: "#D6ECF8",
          200: "#B7D7EE",
          300: "#7AB8E0",
          400: "#3B95D1",
          500: "#006BB4",
          600: "#006BB4",
          700: "#00538C",
          800: "#00406D",
          900: "#002E4F",
          950: "#001E34",
        },
      },
      fontFamily: {
        sans: [
          "Inter",
          "-apple-system",
          "BlinkMacSystemFont",
          '"Segoe UI"',
          "Roboto",
          "Helvetica",
          "Arial",
          "sans-serif",
        ],
        mono: [
          '"JetBrains Mono"',
          '"SFMono-Regular"',
          "Menlo",
          "Monaco",
          "Consolas",
          "monospace",
        ],
      },
    },
  },
  plugins: [],
} satisfies Config;
