import { defineConfig } from "vitest/config";
import react from "@vitejs/plugin-react";

// Component and API-client tests run in jsdom with a mocked fetch: no backend needed.
export default defineConfig({
  plugins: [react()],
  test: {
    environment: "jsdom",
    include: ["src/**/*.test.{ts,tsx}"],
    restoreMocks: true,
  },
});
