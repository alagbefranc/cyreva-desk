import { defineConfig } from "vitest/config";

// Test files share one Postgres cluster, and roles are cluster-wide, so two
// files migrating at the same moment race on creating them.
export default defineConfig({ test: { fileParallelism: false, hookTimeout: 30000 } });
