/** Starts the world once for the whole end-to-end run and hands its addresses to the tests. */
import type { TestProject } from "vitest/node";
import type { Seeded } from "./seed.ts";
import { startWorld } from "./world.ts";

export interface WorldInfo {
  dbUrl: string;
  apiUrl: string;
  portalUrl: string;
  logDir: string;
  seeded: Seeded;
}
declare module "vitest" {
  export interface ProvidedContext {
    world: WorldInfo;
  }
}

export default async function setup(project: TestProject): Promise<() => Promise<void>> {
  const world = await startWorld();
  project.provide("world", { dbUrl: world.dbUrl, apiUrl: world.apiUrl, portalUrl: world.portalUrl, logDir: world.logDir, seeded: world.seeded });
  return () => world.stop();
}
