import { beforeEach, describe, expect, it } from "vitest";
import { ApiError, apiGet, apiSend, clearToken, clinicPath, configureApi, errorMessage, hasToken, kindOf, setSignInEndedHandler, setToken } from "../src/client/api.ts";
import { S } from "../src/client/strings.ts";

const CLINIC = "0a0a0a0a-1111-4222-8333-444444444444";
const TOKEN = "cyr_unit_test_token_not_a_real_one";

interface Call {
  url: string;
  init: RequestInit;
}
function fakeFetch(answers: (Response | Error)[]) {
  const calls: Call[] = [];
  const slept: number[] = [];
  configureApi({
    fetch: (async (url: unknown, init?: RequestInit) => {
      calls.push({ url: String(url), init: init ?? {} });
      const next = answers.shift();
      if (next === undefined) throw new Error("no more answers");
      if (next instanceof Error) throw next;
      return next;
    }) as typeof fetch,
    sleep: async (ms) => {
      slept.push(ms);
    },
  });
  return { calls, slept };
}
const json = (status: number, body: unknown, headers: Record<string, string> = {}) =>
  new Response(JSON.stringify(body), { status, headers: { "content-type": "application/json", ...headers } });
const caught = async (p: Promise<unknown>): Promise<ApiError> => {
  try {
    await p;
  } catch (err) {
    if (err instanceof ApiError) return err;
    throw err;
  }
  throw new Error("did not fail");
};

let ended = 0;
beforeEach(() => {
  ended = 0;
  setSignInEndedHandler(() => ended++);
  setToken(TOKEN);
});

describe("the portal's calls to the API", () => {
  it("send the token in the Authorization header only, with no cookies, to a relative path", async () => {
    const f = fakeFetch([json(200, { ok: true })]);
    expect(await apiGet(clinicPath(CLINIC, "devices"))).toEqual({ ok: true });
    const { url, init } = f.calls[0]!;
    expect(url).toBe(`/v1/clinics/${CLINIC}/devices`);
    expect(url).not.toContain(TOKEN);
    expect(init.headers).toEqual({ authorization: `Bearer ${TOKEN}`, accept: "application/json" });
    expect(init.credentials).toBe("omit");
    expect(init.redirect).toBe("error");
    expect(init.cache).toBe("no-store");
    expect(init.referrerPolicy).toBe("no-referrer");
    expect(init.body).toBeUndefined();
  });

  it("build paths only from a UUID and fixed words", () => {
    expect(clinicPath(CLINIC, "actions", CLINIC, "approve")).toBe(`/v1/clinics/${CLINIC}/actions/${CLINIC}/approve`);
    expect(() => clinicPath("../x", "devices")).toThrow(ApiError);
    expect(() => clinicPath(CLINIC, "tickets", "../../operator")).toThrow(ApiError);
    expect(() => clinicPath(CLINIC, "tickets?x=1")).toThrow(ApiError);
    expect(() => clinicPath(CLINIC, "a/b")).toThrow(ApiError);
  });

  it("end the sign-in on a 401: the token is dropped and the handler is told once", async () => {
    fakeFetch([json(401, { error: "invalid token" })]);
    const err = await caught(apiGet("/v1/me"));
    expect(err.kind).toBe("signin");
    expect(hasToken()).toBe(false);
    expect(ended).toBe(1);
    // With no token nothing is sent at all.
    const f = fakeFetch([]);
    expect((await caught(apiGet("/v1/me"))).kind).toBe("signin");
    expect(f.calls).toHaveLength(0);
  });

  it("do not let a late 401 for an old token end a newer sign-in", async () => {
    let release: (r: Response) => void = () => {};
    configureApi({ fetch: (() => new Promise<Response>((resolve) => (release = resolve))) as typeof fetch });
    const old = caught(apiGet("/v1/me"));
    setToken("cyr_another_unit_test_token");
    release(json(401, { error: "invalid token" }));
    await old;
    expect(hasToken()).toBe(true);
    expect(ended).toBe(0);
  });

  it("retry a read once when the service is busy, after the wait it names, and never a write", async () => {
    const f = fakeFetch([json(503, { error: "busy" }, { "retry-after": "2" }), json(200, { n: 1 })]);
    expect(await apiGet("/v1/me")).toEqual({ n: 1 });
    expect(f.calls).toHaveLength(2);
    expect(f.slept).toEqual([2000]);

    const g = fakeFetch([json(429, { error: "busy" }, { "retry-after": "9999" }), json(429, { error: "busy" })]);
    expect((await caught(apiGet("/v1/me"))).kind).toBe("busy");
    expect(g.calls).toHaveLength(2);
    expect(g.slept).toEqual([5000]);

    const w = fakeFetch([json(503, { error: "busy", on: true, cancelPending: true })]);
    const err = await caught(apiSend("PUT", clinicPath(CLINIC, "ai-kill-switch"), '{"on":true}'));
    expect(w.calls).toHaveLength(1);
    expect(w.slept).toEqual([]);
    expect(err.kind).toBe("busy");
    expect(err.body).toEqual({ error: "busy", on: true, cancelPending: true });
  });

  it("send a write's JSON exactly as given", async () => {
    const f = fakeFetch([json(200, { id: "x", status: "declined" })]);
    const body = '{"action":"device.wipe","targetId":"t","params":{}}';
    await apiSend("POST", clinicPath(CLINIC, "actions", CLINIC, "decline"), body);
    expect(f.calls[0]!.init.body).toBe(body);
    expect(f.calls[0]!.init.method).toBe("POST");
    expect(f.calls[0]!.init.headers).toEqual({ authorization: `Bearer ${TOKEN}`, accept: "application/json", "content-type": "application/json" });
  });

  it("name failures in fixed words and never show the server's own text", async () => {
    const cases: [Response | Error, string][] = [
      [json(404, { error: "clinic not found" }), S.errors.clinicGone],
      [json(404, { error: "<script>alert(1)</script>" }), S.errors.notFound],
      [json(403, { error: "forbidden" }), S.errors.refused],
      [json(409, { error: "action is not waiting for approval" }), S.errors.conflict],
      [json(422, { error: "<img src=x onerror=alert(1)>" }), S.errors.other],
      [json(500, { error: "<img src=x onerror=alert(1)>" }), S.errors.unconfirmed],
      [new Response("<html>not json</html>", { status: 200 }), S.errors.unreadable],
    ];
    for (const [answer, words] of cases) {
      fakeFetch([answer]);
      setToken(TOKEN);
      const err = await caught(apiSend("POST", "/v1/x", "{}"));
      expect(errorMessage(err)).toBe(words);
      expect(errorMessage(err)).not.toMatch(/[<>]/);
    }
    expect(S.errors.clinicGone).toBe("This sign-in can no longer see the clinic.");
    expect(S.errors.busy).toBe("The service is busy. Wait a moment and try again.");
    expect(S.errors.network).toMatch(/^Cannot reach Cyreva Desk\./);
    expect(errorMessage(new Error("<b>boom</b>"))).toBe(S.errors.unreadable);
    clearToken();
  });

  it("never say 'nothing was changed' about a write that got no definite answer: a timeout at the portal, a bad gateway, a failure inside the service, a connection that broke", async () => {
    const noAnswer: (Response | Error)[] = [
      json(504, { error: "the service did not answer in time" }),
      json(502, { error: "the service could not be reached" }),
      json(500, { error: "internal error" }),
      new Response("<html>gateway</html>", { status: 504 }),
      new TypeError("fetch failed"),
    ];
    for (const answer of noAnswer) {
      for (const [method, path] of [["POST", clinicPath(CLINIC, "actions", CLINIC, "approve")], ["PUT", clinicPath(CLINIC, "ai-kill-switch")], ["POST", clinicPath(CLINIC, "tickets")]] as const) {
        const f = fakeFetch([answer instanceof Response ? answer.clone() : answer]);
        setToken(TOKEN);
        const err = await caught(apiSend(method, path, "{}"));
        expect(err.kind).toBe("unconfirmed");
        expect(errorMessage(err)).toBe("We could not confirm whether this went through. Check below before trying again.");
        expect(errorMessage(err)).not.toMatch(/nothing was changed/i);
        // And it is not sent a second time.
        expect(f.calls).toHaveLength(1);
      }
    }
    // A definite refusal still says so.
    for (const status of [400, 409, 413, 415, 422]) expect(S.errors[kindOf(status, "", true)]).toMatch(/Nothing was changed/);
    clearToken();
  });

  it("say of a failed read only that it failed: never that 'nothing was changed', and 'not answering' when the service behind the portal is down", async () => {
    const cases: [Response | Error, string][] = [
      [json(502, { error: "the service could not be reached" }), "Cyreva Desk is not answering right now. Wait a moment and try again."],
      [json(504, { error: "the service did not answer in time" }), "Cyreva Desk is not answering right now. Wait a moment and try again."],
      [json(500, { error: "internal error" }), "This could not be loaded. Try again."],
      [json(400, { error: "after is not an alert of this clinic" }), "This could not be loaded. Try again."],
      [new TypeError("fetch failed"), "Cannot reach Cyreva Desk. Check your connection and try again."],
    ];
    for (const [answer, words] of cases) {
      fakeFetch([answer]);
      setToken(TOKEN);
      const err = await caught(apiGet(clinicPath(CLINIC, "devices")));
      expect(errorMessage(err)).toBe(words);
    }
    for (const status of [400, 402, 405, 500, 501, 502, 504]) expect(S.errors[kindOf(status, "", false)], String(status)).not.toMatch(/changed/i);
    clearToken();
  });
});
