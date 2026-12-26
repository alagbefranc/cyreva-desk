/**
 * What the operator's code can reach at all, read off its source: the API
 * over HTTP and the model provider's SDK. No database driver, no Microsoft
 * Graph, no gateway, no other way out.
 */
import { readFileSync, readdirSync } from "node:fs";
import { join } from "node:path";
import { describe, expect, it } from "vitest";
import { createApi } from "../src/api-client.ts";

const dir = join(import.meta.dirname, "..", "src");
const files = readdirSync(dir).filter((f) => f.endsWith(".ts"));
const source = Object.fromEntries(files.map((f) => [f, readFileSync(join(dir, f), "utf8")]));

describe("the operator's source", () => {
  it("imports its own files, node:crypto and the model provider's SDK (in the adapter alone), and nothing else", () => {
    const imports: Record<string, string[]> = {};
    for (const [file, text] of Object.entries(source)) {
      imports[file] = [...text.matchAll(/(?:from|import)\s+["']([^"']+)["']|import\(\s*["']([^"']+)["']/g)].map((m) => (m[1] ?? m[2])!).filter((s) => !s.startsWith("./"));
    }
    expect(Object.fromEntries(Object.entries(imports).filter(([, v]) => v.length > 0))).toEqual({
      "claude-model.ts": ["@anthropic-ai/sdk"],
      "prompt.ts": ["node:crypto"],
    });
    const pkg = JSON.parse(readFileSync(join(dir, "..", "package.json"), "utf8"));
    // What ships: the SDK. The database driver and the API are for the tests alone.
    expect(Object.keys(pkg.dependencies)).toEqual(["@anthropic-ai/sdk"]);
  });

  it("has no database, Graph or gateway in it, starts no process, reads no file, and calls fetch in one place", () => {
    const all = Object.values(source).join("\n");
    for (const banned of [/\bpg\b/, /DATABASE_URL/, /postgres/i, /graph\.microsoft/i, /child_process/, /node:fs/, /node:net/, /\beval\(/, /new Function/]) {
      expect(all, String(banned)).not.toMatch(banned);
    }
    const fetchers = Object.entries(source).filter(([, text]) => /\bfetch\(/.test(text)).map(([f]) => f);
    expect(fetchers).toEqual(["api-client.ts"]);
    // The environment is read in the configuration and the entry point only; the provider's key by nobody here but the SDK.
    expect(Object.entries(source).filter(([, text]) => /process\.env/.test(text)).map(([f]) => f)).toEqual(["main.ts"]);
    expect(all.match(/ANTHROPIC_API_KEY/g)!.length).toBeGreaterThan(0);
    expect(all).not.toMatch(/env\.ANTHROPIC_API_KEY\s*[^)\s]/); // only tested for presence, never read into a value
  });
});

describe("the API client", () => {
  it("offers a fixed list of calls: none approves, dismisses, closes, changes autonomy or a switch, or takes a path from its caller", () => {
    const api = createApi({ baseUrl: "http://x", token: "t", fetch: async () => ({ status: 200, text: async () => "{}" }) });
    expect(Object.keys(api).sort()).toEqual(["claim", "finish", "heartbeat", "refusal", "requestAction", "ticketMessage", "ticketStatus", "ticketUnassign", "update", "work"]);
    expect(source["api-client.ts"]).not.toMatch(/approve|dismiss|autonomy|kill-switch|ai-operator|enrolment|allow-list|DELETE/);
  });

  it("sends the token in the Authorization header only, puts only ids into paths, and retries a busy API a few times", async () => {
    const seen: { url: string; init: any }[] = [];
    let busy = 2;
    const api = createApi({
      baseUrl: "http://api.test/",
      token: "TOKENVALUE",
      retryDelaysMs: [1, 1],
      fetch: async (url, init) => {
        seen.push({ url, init });
        return busy-- > 0 ? { status: 503, text: async () => "" } : { status: 200, text: async () => '{"clinics":[]}' };
      },
    });
    expect(await api.work()).toEqual({ status: 200, body: { clinics: [] } });
    expect(seen).toHaveLength(3);
    expect(seen[0]!.url).toBe("http://api.test/v1/operator/work");
    expect(seen[0]!.init.headers).toEqual({ authorization: "Bearer TOKENVALUE" });
    expect(JSON.stringify(seen.map((s) => [s.url, s.init.body]))).not.toContain("TOKENVALUE");
    expect(() => api.claim("../../v1/clinics/x/approve")).toThrow("not an id");
    expect(() => api.ticketMessage("7c0e1a52-0000-4000-8000-000000000001", "1/../../actions", "x", "public")).toThrow("not an id");
    expect(seen).toHaveLength(3);
    busy = 99;
    await expect(api.work()).rejects.toThrow("not available");
    expect(String(await api.work().catch((e: unknown) => e))).not.toContain("TOKENVALUE");
  });

  it("a write that got no answer is never sent again: it may have been carried out; a read is tried again", async () => {
    const sent: string[] = [];
    const api = createApi({
      baseUrl: "http://api.test",
      token: "t",
      retryDelaysMs: [1, 1],
      // No answer at all: a timeout, or a connection cut after the request went out.
      fetch: async (_url, init) => {
        sent.push(init.method);
        throw new Error("timeout");
      },
    });
    const clinic = "7c0e1a52-0000-4000-8000-000000000001";
    const ticket = "7c0e1a52-0000-4000-8000-000000000002";
    for (const write of [
      () => api.ticketMessage(clinic, ticket, "Hold the power button.", "public"),
      () => api.ticketStatus(clinic, ticket, "waiting_on_staff"),
      () => api.ticketUnassign(clinic, ticket),
      () => api.requestAction(clinic, { action: "device.isolate", targetId: ticket, alertId: ticket }),
      () => api.update(clinic, ticket, { fallback: "fallback_timeout" }),
      () => api.claim(clinic),
      () => api.finish(clinic, ticket, { outcome: "completed", turns: 1, inputTokens: 1, outputTokens: 1 }),
    ]) {
      sent.length = 0;
      await expect(write()).rejects.toThrow("not available");
      expect(sent).toHaveLength(1);
    }
    sent.length = 0;
    await expect(api.work()).rejects.toThrow("not available");
    expect(sent).toEqual(["GET", "GET", "GET"]);
    // A write the API answered "busy" to was not carried out, and is sent again.
    let busy = 1;
    const answered = createApi({ baseUrl: "http://api.test", token: "t", retryDelaysMs: [1], fetch: async () => (busy-- > 0 ? { status: 503, text: async () => "" } : { status: 201, text: async () => "{}" }) });
    expect((await answered.ticketMessage(clinic, ticket, "x", "public")).status).toBe(201);
  });
});
