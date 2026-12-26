import { defineConfig } from "vitest/config";

// End to end: a real API process on its own database, the real portal server
// and Chromium. One file at a time, tests in order: they share one seeded
// world, and some of them change it.
export default defineConfig({
  test: {
    include: ["e2e/**/*.e2e.ts"],
    globalSetup: ["e2e/global-setup.ts"],
    fileParallelism: false,
    sequence: { concurrent: false },
    testTimeout: 60_000,
    hookTimeout: 120_000,
  },
});
