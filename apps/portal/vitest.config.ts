import { defineConfig } from "vitest/config";

// Unit tests only: no browser, no database. The end-to-end tests have their
// own configuration (vitest.e2e.config.ts) and are not part of `pnpm test`.
export default defineConfig({ test: { include: ["test/**/*.test.ts"] } });
