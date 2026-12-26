/**
 * Account takeover detection, the part that reads Graph: the three reads
 * (sign-ins, inbox rules, consents) against FakeGraph, and the rules that
 * are judged from one rule or one consent. The sign-in rules are judged in
 * the database (packages/db/test/account-alerts.test.ts).
 */
import { randomBytes, randomUUID } from "node:crypto";
import { beforeEach, describe, expect, it } from "vitest";
import {
  GraphClient,
  GraphError,
  MAIL_FILE_SCOPES,
  RULE_LIST_MAX,
  SECURITY_PHRASES,
  TRUSTED_APP_OWNER_TENANTS,
  classifyConsent,
  classifyInboxRule,
  cleanText,
  externalAddresses,
  consentNeedsLookup,
  externalDomains,
  matchedPhrases,
  rulesNotReadToEnd,
  secretCredential,
  type GraphClientOptions,
  type InboxRule,
  type PermissionGrant,
  type ServicePrincipal,
} from "../src/index.ts";
import { FAKE_PERMISSIONS, FakeGraph, type FakeCall, type FakeSignInEvent } from "../src/testing.ts";

const CLIENT_ID = randomUUID();
const TENANT = randomUUID();
const SECRET = `test-${randomBytes(18).toString("base64url")}`;
const DOMAINS = ["clinic.test", "clinic.onmicrosoft.test"];
const FOLDER = "AAMkAGfolder";

const rule = (over: Partial<InboxRule> = {}): InboxRule => ({
  id: "AQAAAJ5dZqA=",
  displayName: "Rule",
  isEnabled: true,
  forwardTo: [],
  forwardAsAttachmentTo: [],
  redirectTo: [],
  delete: false,
  permanentDelete: false,
  markAsRead: false,
  moveToFolder: null,
  contains: [],
  people: [],
  // Most rules of these tests stand for one with some condition; the ones without say so.
  hasConditions: true,
  truncated: [],
  ...over,
});

describe("inbox rules: what is a signal", () => {
  it.each([
    ["forwards outside", { forwardTo: ["drop@evil.example"] }, ["forward"]],
    ["redirects outside", { redirectTo: ["drop@evil.example"] }, ["redirect"]],
    ["forwards as attachment outside", { forwardAsAttachmentTo: ["drop@evil.example"] }, ["forward_as_attachment"]],
  ] as [string, Partial<InboxRule>, string[]][])("a rule that %s the tenant's verified domains", (_n, over, actions) => {
    const s = classifyInboxRule(rule({ ...over, displayName: "." }), DOMAINS);
    expect(s).toMatchObject({ name: ".", actions, forwardDomains: ["evil.example"], matchedWords: [], oversize: [] });
    expect(s!.fingerprint).toMatch(/^[0-9a-f]{64}$/);
  });

  it.each([
    ["deletes", { delete: true }, "delete"],
    ["permanently deletes", { permanentDelete: true }, "permanent_delete"],
    ["marks as read", { markAsRead: true }, "mark_read"],
    ["moves", { moveToFolder: FOLDER }, "move"],
  ] as [string, Partial<InboxRule>, string][])("a rule that %s mail matching security phrases: the usual hiding rule", (_n, over, action) => {
    const s = classifyInboxRule(rule({ ...over, contains: ["Password Reset", "your account was HACKED", "invoice"] }), DOMAINS);
    expect(s).toMatchObject({ actions: [action], forwardDomains: [], matchedWords: ["hacked", "password reset"] });
  });

  it("a move is a hiding move only into a folder known to hide mail; the connector knows none today", () => {
    const r = rule({ moveToFolder: FOLDER, contains: ["phishing"] });
    expect(classifyInboxRule(r, DOMAINS)!.actions).toEqual(["move"]);
    expect(classifyInboxRule(r, DOMAINS, { hidingFolderIds: new Set(["other"]) })!.actions).toEqual(["move"]);
    expect(classifyInboxRule(r, DOMAINS, { hidingFolderIds: new Set([FOLDER]) })!.actions).toEqual(["move_hidden"]);
  });

  it("both at once is one signal with both sets of facts", () => {
    const s = classifyInboxRule(rule({ forwardTo: ["a@evil.example", "b@other.example", "c@clinic.test"], delete: true, contains: ["phishing"] }), DOMAINS);
    expect(s).toMatchObject({ actions: ["forward", "delete"], forwardDomains: ["evil.example", "other.example"], matchedWords: ["phishing"] });
  });

  // Reviewer scenarios A1 and A2, and the other everyday rules of a clinic: the
  // security phrases match as WHOLE words or phrases, never as substrings.
  it.each([
    ["files 'Coronavirus update' into a folder", { moveToFolder: FOLDER, contains: ["coronavirus update"] }],
    ["deletes 'Coronavirus update' mail", { delete: true, contains: ["coronavirus update"] }],
    ["files helpdesk mail by its sender", { moveToFolder: FOLDER, contains: ["helpdesk@it-provider.example"] }],
    ["deletes antivirus renewal notices", { delete: true, contains: ["antivirus renewal", "your antivirus"] }],
    ["files Social Security statements", { moveToFolder: FOLDER, contains: ["social security statement"] }],
    ["marks 'password' mail as read (a single everyday word is not on the list)", { markAsRead: true, contains: ["password"] }],
    ["deletes mail about 'scampi' or 'unhacked' or 'mfa-like'", { delete: true, contains: ["scampi", "unhacked", "mfalike", "phishingtrip"] }],
    ["deletes on two words of a phrase that are not next to each other", { delete: true, contains: ["password was never reset", "security: no alert", "alert security"] }],
    ["files newsletters into a folder", { moveToFolder: FOLDER, contains: ["newsletter", "unsubscribe"] }],
    ["forwards to a colleague in the clinic", { forwardTo: ["Reception@Clinic.Test"] }],
    ["redirects to the tenant's other verified domain", { redirectTo: ["x@clinic.onmicrosoft.test"] }],
    ["deletes mail from a noisy sender", { delete: true, contains: ["noreply@lab-results.example", "fax"] }],
    // Reviewer scenario B1: a single word of the list in a sender's or recipient's name or address is not a match.
    ["deletes a museum's newsletter by its sender", { delete: true, people: ["museum of fine arts", "newsletter@mfa.org"] }],
    ["deletes a vendor's offers by its sender", { permanentDelete: true, people: ["acme 2fa app offers", "offers@acme.example"] }],
    ["deletes mail sent to an address with a single word of the list", { delete: true, people: ["phishing@clinic.test", "scam hacker phish", "mfa@clinic.test"] }],
    ["moves mail with no condition at all", { moveToFolder: FOLDER, hasConditions: false }],
    ["marks all mail as read, with no condition at all", { markAsRead: true, hasConditions: false }],
    ["deletes by some condition that is not text (it has one)", { delete: true }],
    ["only categorises mail that mentions a password reset (it takes nothing away)", { contains: ["password reset"] }],
    ["forwards to a directory name that is not an address", { forwardTo: ["/o=ExchangeLabs/ou=group/cn=Recipients/cn=reception"] }],
    ["would forward outside, but is switched off", { isEnabled: false, forwardTo: ["drop@evil.example"] }],
    ["would hide security mail, but is switched off", { isEnabled: false, delete: true, contains: ["phishing"] }],
  ] as [string, Partial<InboxRule>][])("NOT a signal: a rule that %s", (_n, over) => {
    expect(classifyInboxRule(rule(over), DOMAINS)).toBeNull();
  });

  it("phrases match whole words in order, ignoring case and punctuation", () => {
    expect(matchedPhrases(["RE: [Security Alert] new sign-in"])).toEqual(["security alert", "new sign-in"]);
    expect(matchedPhrases(["Reset your password!", "MFA"])).toEqual(["mfa", "reset your password"]);
    expect(matchedPhrases(["sign in attempt", "Suspicious_Activity"])).toEqual(["suspicious activity", "sign-in attempt"]);
    expect(matchedPhrases(["coronavirus", "helpdesk", "insecurity alerting", "passwords reset"])).toEqual([]);
    expect(matchedPhrases([])).toEqual([]);
  });

  it("outside means: not exactly one of the verified domains", () => {
    expect(externalDomains(["a@clinic.test", "b@CLINIC.TEST.", "c@mail.clinic.test", "d@clinic.test.evil.example", "e@evil.example", "e2@evil.example"], DOMAINS)).toEqual([
      "clinic.test.evil.example",
      "evil.example",
      "mail.clinic.test",
    ]);
    // An address whose domain cannot be stored is still outside.
    expect(externalDomains(["x@evil\u202e.example"], DOMAINS)).toEqual(["unreadable.invalid"]);
    // With no verified domains known, every address is outside: the caller must not judge then.
    expect(externalDomains(["a@clinic.test"], [])).toEqual(["clinic.test"]);
  });

  it("a rule that deletes or permanently deletes with no condition at all is a signal: every message goes, the security mail with it", () => {
    // Reviewer scenario N4.
    expect(classifyInboxRule(rule({ delete: true, hasConditions: false }), DOMAINS)).toMatchObject({ actions: ["delete"], matchedWords: [], forwardDomains: [], oversize: [], allMail: true });
    expect(classifyInboxRule(rule({ permanentDelete: true, markAsRead: true, hasConditions: false }), DOMAINS)).toMatchObject({ actions: ["permanent_delete"], allMail: true });
    // With a condition it is the ordinary deleting rule it was, and an ordinary signal is not marked.
    expect(classifyInboxRule(rule({ delete: true, contains: ["fax"] }), DOMAINS)).toBeNull();
    expect(classifyInboxRule(rule({ delete: true, contains: ["phishing"] }), DOMAINS)).toMatchObject({ actions: ["delete"], allMail: false });
    expect(classifyInboxRule(rule({ forwardTo: ["drop@evil.example"], hasConditions: false }), DOMAINS)).toMatchObject({ actions: ["forward"], allMail: false });
    expect(classifyInboxRule(rule({ delete: true, hasConditions: false, isEnabled: false }), DOMAINS)).toBeNull();
  });

  it("the same rule has the same fingerprint; one that sends mail elsewhere or hides something else is a new one", () => {
    const a = classifyInboxRule(rule({ forwardTo: ["drop@evil.example"] }), DOMAINS)!;
    // An edit that changes neither where mail goes nor what is hidden: the same rule, not reported again.
    expect(classifyInboxRule(rule({ forwardTo: ["drop@evil.example"], displayName: "renamed" }), DOMAINS)!.fingerprint).toBe(a.fingerprint);
    expect(classifyInboxRule(rule({ forwardTo: ["DROP@Evil.Example ", "drop@evil.example"] }), DOMAINS)!.fingerprint).toBe(a.fingerprint);
    expect(classifyInboxRule(rule({ forwardTo: ["drop@evil.example", "reception@clinic.test"] }), DOMAINS)!.fingerprint).toBe(a.fingerprint);
    // Reviewer scenario N3: another person at a domain already forwarded to (a shared mail provider) is
    // somewhere else for the mail to go, added or swapped; and so is a rule widened from one subject to all mail.
    expect(classifyInboxRule(rule({ forwardTo: ["other-person@evil.example", "drop@evil.example"] }), DOMAINS)!.fingerprint).not.toBe(a.fingerprint);
    expect(classifyInboxRule(rule({ forwardTo: ["other-person@evil.example"] }), DOMAINS)!.fingerprint).not.toBe(a.fingerprint);
    expect(classifyInboxRule(rule({ forwardTo: ["drop@evil.example"], hasConditions: false }), DOMAINS)!.fingerprint).not.toBe(a.fingerprint);
    // Only a hash of the addresses is kept: no address is in what is passed on.
    expect(JSON.stringify(classifyInboxRule(rule({ forwardTo: ["other-person@evil.example"] }), DOMAINS))).not.toMatch(/other-person|@/);
    expect(externalAddresses(["B@Evil.example", "a@evil.example", "b@evil.example", "c@clinic.test", "not-an-address"], DOMAINS)).toEqual(["a@evil.example", "b@evil.example"]);
    expect(classifyInboxRule(rule({ forwardTo: ["drop@evil.example"], contains: ["invoice", "statement"] }), DOMAINS)!.fingerprint).toBe(a.fingerprint);
    expect(classifyInboxRule(rule({ forwardTo: ["drop@evil.example"], moveToFolder: FOLDER, contains: ["invoice"] }), DOMAINS)!.fingerprint).toBe(a.fingerprint);
    // Where mail goes changed, or what is hidden did.
    expect(classifyInboxRule(rule({ forwardTo: ["drop@worse.example"] }), DOMAINS)!.fingerprint).not.toBe(a.fingerprint);
    expect(classifyInboxRule(rule({ forwardTo: ["drop@evil.example", "x@second.example"] }), DOMAINS)!.fingerprint).not.toBe(a.fingerprint);
    expect(classifyInboxRule(rule({ redirectTo: ["drop@evil.example"] }), DOMAINS)!.fingerprint).not.toBe(a.fingerprint);
    expect(classifyInboxRule(rule({ forwardTo: ["drop@evil.example"], delete: true, contains: ["phishing"] }), DOMAINS)!.fingerprint).not.toBe(a.fingerprint);
    expect(classifyInboxRule(rule({ id: "other", forwardTo: ["drop@evil.example"] }), DOMAINS)!.fingerprint).not.toBe(a.fingerprint);
  });

  it("what is passed on is bounded, and is facts: domains and our own phrases, never an address or the rule's conditions", () => {
    const many = Array.from({ length: 40 }, (_, i) => `secret-person-${i}@d${i}.example`);
    const s = classifyInboxRule(rule({ forwardTo: many, delete: true, contains: SECURITY_PHRASES.map((w) => `PRIVATE ${w} PRIVATE`) }), DOMAINS)!;
    expect(s.forwardDomains).toHaveLength(8);
    expect(s.matchedWords).toHaveLength(16);
    expect(JSON.stringify(s)).not.toMatch(/secret-person|PRIVATE/i);
    for (const w of s.matchedWords) expect(SECURITY_PHRASES).toContain(w);
  });

  it("every recipient is judged, not the first few: an outside address in 65th place is found", () => {
    // Reviewer scenario E (security lens): 64 colleagues, then the drop address.
    const colleagues = Array.from({ length: 64 }, (_, i) => `colleague${i}@clinic.test`);
    const s = classifyInboxRule(rule({ forwardTo: [...colleagues, "drop@evil.example"] }), DOMAINS)!;
    expect(s).toMatchObject({ actions: ["forward"], forwardDomains: ["evil.example"], oversize: [] });
    const words = Array.from({ length: 64 }, (_, i) => `word${i}`);
    expect(classifyInboxRule(rule({ delete: true, contains: [...words, "phishing"] }), DOMAINS)).toMatchObject({ matchedWords: ["phishing"], oversize: [] });
  });

  it("a rule whose lists were cut is reported as too large to read fully, never passed as clean", () => {
    // All that was read is inside the clinic and ordinary: on its facts alone this would be no signal.
    // It keeps the actions it is known to have (a recipient beyond the cut may be outside), so it can count beside another signal.
    const cut = rule({ forwardTo: ["a@clinic.test"], truncated: ["recipients"] });
    expect(classifyInboxRule(cut, DOMAINS)).toMatchObject({ actions: ["forward"], forwardDomains: [], matchedWords: [], oversize: ["recipients"] });
    expect(classifyInboxRule(rule({ delete: true, contains: ["fax"], truncated: ["conditions", "recipients"] }), DOMAINS)).toMatchObject({ actions: ["delete"], oversize: ["conditions", "recipients"] });
    // Reviewer scenario N4: a padded condition list in front of the phrase. The deleting is kept; what was not cut is not guessed at.
    expect(classifyInboxRule(rule({ delete: true, markAsRead: true, contains: ["filler"], truncated: ["conditions"] }), DOMAINS)).toMatchObject({ actions: ["delete", "mark_read"], matchedWords: [], oversize: ["conditions"] });
    expect(classifyInboxRule(rule({ delete: true, contains: ["fax"], forwardTo: ["a@clinic.test"], truncated: ["conditions"] }), DOMAINS)).toMatchObject({ actions: ["delete"] });
    expect(classifyInboxRule(rule({ delete: true, contains: ["fax"], truncated: ["recipients"] }), DOMAINS)).toMatchObject({ actions: [] });
    // Reported once: the same cut rule has the same fingerprint, and it differs from the rule read whole.
    expect(classifyInboxRule(cut, DOMAINS)!.fingerprint).toBe(classifyInboxRule({ ...cut, displayName: "x" }, DOMAINS)!.fingerprint);
    expect(classifyInboxRule(rule({ forwardTo: ["d@evil.example"], truncated: ["recipients"] }), DOMAINS)!.fingerprint).not.toBe(
      classifyInboxRule(rule({ forwardTo: ["d@evil.example"] }), DOMAINS)!.fingerprint,
    );
    // A mailbox whose list of rules was not read to its end: one signal per mailbox, the same each time.
    const a = randomUUID();
    expect(rulesNotReadToEnd(a)).toMatchObject({ actions: [], forwardDomains: [], matchedWords: [], oversize: ["rules"], name: "" });
    expect(rulesNotReadToEnd(a.toUpperCase()).fingerprint).toBe(rulesNotReadToEnd(a).fingerprint);
    expect(rulesNotReadToEnd(randomUUID()).fingerprint).not.toBe(rulesNotReadToEnd(a).fingerprint);
  });

  it("the phrase list is tight and is what the database accepts: lower case, short, plain, no everyday single word", () => {
    expect(SECURITY_PHRASES.length).toBeLessThanOrEqual(32);
    expect(new Set(SECURITY_PHRASES).size).toBe(SECURITY_PHRASES.length);
    for (const w of SECURITY_PHRASES) expect(w).toMatch(/^[a-z0-9 -]{1,32}$/);
    for (const everyday of ["virus", "security", "password", "helpdesk", "fraud", "hack", "alert", "invoice", "account", "verify", "login", "sign-in"]) {
      expect(SECURITY_PHRASES).not.toContain(everyday);
    }
  });
});

describe("text a tenant wrote", () => {
  it("is cut on a whole character, and half a surrogate pair never leaves the client", () => {
    // Reviewer finding 1: 255 characters and an emoji. Cutting at 256 units would leave half of it.
    const cut = cleanText("a".repeat(255) + "\u{1F600}", 256);
    expect(cut).toBe("a".repeat(255));
    expect(cleanText("a".repeat(254) + "\u{1F600}", 256)).toBe("a".repeat(254) + "\u{1F600}");
    // A lone surrogate that was already in the text, at either end or in the middle.
    expect(cleanText("Invoices \ud83d", 256)).toBe("Invoices ?");
    expect(cleanText("\ude00x\ud83d\ud83dy", 256)).toBe("?x??y");
    for (const s of [cut, cleanText("Invoices \ud83d", 256), cleanText("\ud83d".repeat(300), 256)]) {
      expect(s.isWellFormed()).toBe(true);
      expect(s.length).toBeLessThanOrEqual(256);
    }
    expect(cleanText("a\u0000b\u0007c", 10)).toBe("a b c");
    expect(cleanText(42, 10)).toBe("");
    expect(cleanText("", 10)).toBe("");
  });
});

const app = (over: Partial<ServicePrincipal> = {}): ServicePrincipal => ({
  id: randomUUID(),
  appId: randomUUID(),
  appDisplayName: "Mail Helper",
  verifiedPublisherId: null,
  appOwnerOrganizationId: randomUUID(),
  ...over,
});
const grant = (over: Partial<PermissionGrant> = {}): PermissionGrant => ({
  id: "grant-1",
  clientId: randomUUID(),
  consentType: "Principal",
  principalId: randomUUID(),
  scope: "Mail.Read offline_access",
  ...over,
});

describe("application consents: what is a signal", () => {
  it("one user's consent of mail or file scopes to an application with no verified publisher", () => {
    const a = app();
    const g = grant({ scope: " User.Read Mail.ReadWrite  Files.Read.All openid " });
    const s = classifyConsent(g, a, TENANT)!;
    expect(s).toMatchObject({ principalId: g.principalId, appName: "Mail Helper", appId: a.appId });
    // The scopes that matter first.
    expect(s.scopes).toEqual(["Files.Read.All", "Mail.ReadWrite", "User.Read", "openid"]);
    expect(s.fingerprint).toMatch(/^[0-9a-f]{64}$/);
  });

  it.each(["Mail.Read", "Mail.Send", "MailboxSettings.ReadWrite", "Files.ReadWrite.All", "Sites.Read.All", "full_access_as_user", "EWS.AccessAsUser.All", "IMAP.AccessAsUser.All"])(
    "%s reaches mail or files",
    (scope) => {
      expect(classifyConsent(grant({ scope }), app(), TENANT)).not.toBeNull();
      expect(consentNeedsLookup(grant({ scope }))).toBe(true);
    },
  );

  it.each([
    ["a verified publisher's application", grant(), app({ verifiedPublisherId: "1234567" })],
    ["Microsoft's own application", grant(), app({ appOwnerOrganizationId: TRUSTED_APP_OWNER_TENANTS[0]! })],
    ["sign-in and profile scopes only", grant({ scope: "User.Read openid profile email offline_access" }), app()],
    ["calendar and contacts scopes", grant({ scope: "Calendars.Read Contacts.Read" }), app()],
    ["reading mailbox settings without writing them", grant({ scope: "MailboxSettings.Read" }), app()],
    ["a scope that only looks like one", grant({ scope: "Mailing.List Filesystem.x SitesX" }), app()],
    ["a tenant-wide grant by an administrator", grant({ consentType: "AllPrincipals", principalId: null }), app()],
    ["a grant with no user", grant({ principalId: null }), app()],
    ["an application with no application id", grant(), app({ appId: "" })],
    // Reviewer scenario D: an application the clinic or its IT provider registered in the clinic's own tenant.
    ["the clinic's own application, which has no verified publisher", grant({ scope: "Files.ReadWrite User.Read" }), app({ appDisplayName: "Clinic scan-to-OneDrive", appOwnerOrganizationId: TENANT })],
    ["the clinic's own application, whatever the letter case of the tenant id", grant(), app({ appOwnerOrganizationId: TENANT.toLowerCase() }), TENANT.toUpperCase()],
  ] as [string, PermissionGrant, ServicePrincipal, string?][])("NOT a signal: %s", (_n, g, a, tenant) => {
    expect(classifyConsent(g, a, tenant ?? TENANT)).toBeNull();
  });

  it("an application registered in ANOTHER tenant with no verified publisher is still a signal, and so is one with no owner on record", () => {
    expect(classifyConsent(grant(), app({ appOwnerOrganizationId: randomUUID() }), TENANT)).not.toBeNull();
    expect(classifyConsent(grant(), app({ appOwnerOrganizationId: null }), TENANT)).not.toBeNull();
  });

  it("an application is looked up only for a grant that could be a signal", () => {
    expect(consentNeedsLookup(grant({ scope: "User.Read" }))).toBe(false);
    expect(consentNeedsLookup(grant({ consentType: "AllPrincipals", principalId: null }))).toBe(false);
  });

  it("more scopes on the same grant is a new fingerprint; the order of scopes is not", () => {
    const a = app();
    const one = classifyConsent(grant({ scope: "Mail.Read User.Read" }), a, TENANT)!.fingerprint;
    expect(classifyConsent(grant({ scope: "User.Read Mail.Read" }), a, TENANT)!.fingerprint).toBe(one);
    expect(classifyConsent(grant({ scope: "Mail.Read User.Read Files.Read" }), a, TENANT)!.fingerprint).not.toBe(one);
  });

  it("scope names are plain, and bounded in number", () => {
    const s = classifyConsent(grant({ scope: `Mail.Read bad\u202escope ${Array.from({ length: 100 }, (_, i) => `X.${i}`).join(" ")}` }), app(), TENANT)!;
    expect(s.scopes).toHaveLength(64);
    expect(s.scopes[0]).toBe("Mail.Read");
    for (const x of s.scopes) expect(x).toMatch(/^[A-Za-z0-9_.:/-]{1,128}$/);
    for (const m of MAIL_FILE_SCOPES) expect(m).toMatch(/^[A-Za-z_.]+$/);
  });

  it("a scope list too long to store is cut to fit, mail and file scopes first, so the alert is still raised", () => {
    // Reviewer scenario X3: two mail scopes and 64 other names of 36 characters. Joined, the first 64 are over 2048 bytes.
    const others = Array.from({ length: 64 }, (_, i) => `Api.Custom.Scope.Name.Of.Some.Len.${String(i).padStart(2, "0")}`);
    expect(others[0]).toHaveLength(36);
    const g = grant({ scope: [...others, "Mail.Send", "Mail.ReadWrite"].join(" ") });
    const s = classifyConsent(g, app(), TENANT)!;
    const joined = s.scopes.join(" ");
    expect(joined.length).toBeLessThanOrEqual(2048);
    // What the database accepts for `scopes` (alert_detail_ok, migration 0010).
    expect(joined).toMatch(/^[A-Za-z0-9_.:/-]{1,128}( [A-Za-z0-9_.:/-]{1,128}){0,63}$/);
    expect(s.scopes.slice(0, 2)).toEqual(["Mail.ReadWrite", "Mail.Send"]);
    // As many of the others as fit, and no fewer.
    expect(s.scopes.length).toBe(2 + Math.floor((2048 - "Mail.ReadWrite Mail.Send".length) / 37));
    // The fingerprint is over every scope, so a scope beyond the cut that is added later is still a new consent.
    expect(classifyConsent(grant({ scope: `${g.scope} Zz.Extra` }), app(), TENANT)!.fingerprint).not.toBe(s.fingerprint);
    // Mail and file scopes alone that do not fit are cut as well, never sent too long.
    const mail = Array.from({ length: 40 }, (_, i) => `Mail.${"x".repeat(100)}${i}`).join(" ");
    expect(classifyConsent(grant({ scope: mail }), app(), TENANT)!.scopes.join(" ").length).toBeLessThanOrEqual(2048);
  });
});

describe("reading the signals from Graph", () => {
  let fake: FakeGraph;
  let clock: number;
  let sleeps: number[];
  const u1 = randomUUID();
  const u2 = randomUUID();

  function client(over: Partial<GraphClientOptions> = {}): GraphClient {
    return new GraphClient({
      clientId: CLIENT_ID,
      credential: secretCredential(SECRET),
      fetch: fake.fetch,
      now: () => clock,
      sleep: async (ms) => {
        sleeps.push(ms);
        clock += ms;
      },
      ...over,
    });
  }
  const graphCalls = (): FakeCall[] => fake.calls.filter((c) => c.host === "graph.microsoft.com");
  const at = (minutes: number) => new Date(clock - minutes * 60_000).toISOString();
  const event = (n: number, minutesAgo: number, over: Partial<FakeSignInEvent> = {}): FakeSignInEvent => ({
    id: `signin-${n}`,
    userId: u1,
    createdDateTime: at(minutesAgo),
    countryOrRegion: "CA",
    city: "Winnipeg",
    ...over,
  });

  beforeEach(() => {
    fake = new FakeGraph();
    clock = Date.parse("2026-12-24T12:00:00Z");
    sleeps = [];
    fake.now = () => clock;
    fake.addTenant(TENANT, {
      displayName: "Clinic One",
      users: [
        { id: u1, userPrincipalName: "sara@clinic.test" },
        { id: u2, userPrincipalName: "omar@clinic.test" },
      ],
      domains: [
        { id: "clinic.test", isVerified: true },
        { id: "Clinic.OnMicrosoft.test", isVerified: true },
        { id: "pending.example", isVerified: false },
      ],
    });
  });

  it("sign-ins: successful ones since the cursor, oldest first, across pages", async () => {
    const t = fake.tenants.get(TENANT)!;
    t.signIns = [
      event(3, 10, { riskLevelDuringSignIn: "high", riskState: "atRisk", countryOrRegion: "ru", city: "Mos\u0007cow", ipAddress: "198.51.100.9", appDisplayName: "Exchange" }),
      event(1, 30),
      event(2, 20, { errorCode: 50126 }),
      event(0, 90),
      event(4, 5, { countryOrRegion: "" }),
    ];
    const got = (await client().listSignIns(TENANT, new Date(clock - 60 * 60_000)))!;
    expect(got.complete).toBe(true);
    expect(got.rows.map((r) => r.id)).toEqual(["signin-1", "signin-3", "signin-4"]);
    expect(got.rows[1]).toEqual({
      id: "signin-3",
      userId: u1,
      createdDateTime: at(10),
      country: "RU",
      // Control characters never leave the client. (Invisible and direction
      // characters are replaced where the text is stored: alert_text_clean.)
      city: "Mos cow",
      ipAddress: "198.51.100.9",
      appDisplayName: "Exchange",
      riskLevel: "high",
      riskState: "atRisk",
    });
    expect(got.rows[2]!.country).toBeNull();
    const calls = graphCalls().filter((c) => c.path.endsWith("/auditLogs/signIns"));
    expect(calls.length).toBe(2);
    expect(calls.every((c) => c.method === "GET")).toBe(true);
    expect(calls[0]!.query.get("$filter")).toBe(`createdDateTime ge ${new Date(clock - 60 * 60_000).toISOString()} and status/errorCode eq 0`);
    expect(calls[0]!.query.get("$orderby")).toBe("createdDateTime asc");
  });

  it("sign-ins: the page limit ends the reading without an error, with a prefix the caller can carry on from", async () => {
    fake.tenants.get(TENANT)!.signIns = Array.from({ length: 9 }, (_, i) => event(i, 100 - i));
    const got = (await client().listSignIns(TENANT, new Date(clock - 200 * 60_000), { maxPages: 2 }))!;
    expect(got).toMatchObject({ complete: false });
    expect(got.error).toBeUndefined();
    expect(got.rows.map((r) => r.id)).toEqual(["signin-0", "signin-1", "signin-2", "signin-3"]);
    expect(graphCalls().filter((c) => c.path.endsWith("/auditLogs/signIns"))).toHaveLength(2);
    // No more than the client's own limit, whatever is asked for.
    fake.calls.length = 0;
    const capped = (await client({ maxPages: 3 }).listSignIns(TENANT, new Date(clock - 200 * 60_000), { maxPages: 1000 }))!;
    expect(capped.rows).toHaveLength(6);
    expect(capped.complete).toBe(false);
  });

  it("a read the tenant has no licence or permission for answers null, for each signal on its own", async () => {
    const t = fake.tenants.get(TENANT)!;
    t.signIns = [event(1, 5)];
    t.granted = new Set([FAKE_PERMISSIONS.inboxRules, FAKE_PERMISSIONS.domains]);
    const c = client();
    expect(await c.listSignIns(TENANT, new Date(clock - 3600_000))).toBeNull();
    expect(await c.listPermissionGrants(TENANT)).toBeNull();
    expect(await c.listInboxRules(TENANT, u1)).toMatchObject({ rows: [], complete: true, mailbox: true });
    expect(await c.listVerifiedDomains(TENANT)).toEqual(["clinic.test", "clinic.onmicrosoft.test"]);
    t.granted = new Set();
    expect(await c.listInboxRules(TENANT, u1)).toBeNull();
    expect(await c.listVerifiedDomains(TENANT)).toBeNull();
  });

  it("429 with Retry-After is waited out; when retries run out the wait Microsoft asked for is on the error", async () => {
    fake.tenants.get(TENANT)!.signIns = [event(1, 5)];
    let n = 0;
    fake.intercept = (call) => (call.path.endsWith("/auditLogs/signIns") && n++ < 1 ? { status: 429, headers: { "Retry-After": "7" } } : undefined);
    const got = (await client().listSignIns(TENANT, new Date(clock - 3600_000)))!;
    expect(got.rows).toHaveLength(1);
    expect(sleeps).toEqual([7000]);

    sleeps = [];
    fake.intercept = (call) => (call.path.endsWith("/auditLogs/signIns") ? { status: 429, headers: { "Retry-After": "1200" } } : undefined);
    const throttled = (await client().listSignIns(TENANT, new Date(clock - 3600_000)))!;
    expect(throttled).toMatchObject({ rows: [], complete: false });
    expect(throttled.error).toBeInstanceOf(GraphError);
    expect(throttled.error).toMatchObject({ kind: "http", status: 429, retryAfterMs: 1_200_000 });

    // With a deadline too close to wait, the answer comes at once, still carrying the wait.
    sleeps = [];
    const hurried = (await client().listSignIns(TENANT, new Date(clock - 3600_000), { deadline: clock + 5000 }))!;
    expect(hurried.error).toMatchObject({ status: 429, retryAfterMs: 1_200_000 });
    expect(sleeps).toEqual([]);
    // A wait that is absurd is cut to a day.
    fake.intercept = (call) => (call.host === "graph.microsoft.com" ? { status: 429, headers: { "Retry-After": "99999999" } } : undefined);
    expect((await client().listPermissionGrants(TENANT, { deadline: clock + 5000 }))!.error!.retryAfterMs).toBe(86_400_000);
  });

  it("a page that fails part of the way returns what was read, with the error", async () => {
    fake.tenants.get(TENANT)!.signIns = Array.from({ length: 6 }, (_, i) => event(i, 100 - i));
    let n = 0;
    fake.intercept = (call) => (call.path.endsWith("/auditLogs/signIns") && n++ >= 2 ? { status: 500, body: { error: { code: "InternalServerError", message: "SECRET-BODY" } } } : undefined);
    const got = (await client().listSignIns(TENANT, new Date(clock - 200 * 60_000)))!;
    expect(got.rows.map((r) => r.id)).toEqual(["signin-0", "signin-1", "signin-2", "signin-3"]);
    expect(got.complete).toBe(false);
    expect(got.error).toMatchObject({ kind: "http", status: 500 });
    expect(String(got.error)).not.toContain("SECRET-BODY");
  });

  it("inbox rules: metadata only, for one mailbox, from the rules endpoint and no other", async () => {
    const t = fake.tenants.get(TENANT)!;
    t.inboxRules.set(u1, [
      {
        id: "AQAAAJ5dZqA=",
        displayName: "..\u0000",
        conditions: { subjectContains: ["Password"], bodyOrSubjectContains: ["Security Alert"], senderContains: ["helpdesk@"] },
        actions: { forwardTo: ["drop@evil.example"], delete: true, markAsRead: true },
      },
      { id: "AQAAAJ5dZqB=", displayName: "Newsletters", isEnabled: false, actions: { moveToFolder: "AAMkAGfolder" } },
    ]);
    t.inboxRules.set(u2, "none");
    const c = client();
    const got = (await c.listInboxRules(TENANT, u1))!;
    expect(got).toMatchObject({ complete: true, mailbox: true });
    expect(got.rows).toEqual([
      {
        id: "AQAAAJ5dZqA=",
        displayName: ".. ",
        isEnabled: true,
        forwardTo: ["drop@evil.example"],
        forwardAsAttachmentTo: [],
        redirectTo: [],
        delete: true,
        permanentDelete: false,
        markAsRead: true,
        moveToFolder: null,
        contains: ["password", "security alert", "helpdesk@"],
        people: [],
        hasConditions: true,
        truncated: [],
      },
      { id: "AQAAAJ5dZqB=", displayName: "Newsletters", isEnabled: false, forwardTo: [], forwardAsAttachmentTo: [], redirectTo: [], delete: false, permanentDelete: false, markAsRead: false, moveToFolder: "AAMkAGfolder", contains: [], people: [], hasConditions: false, truncated: [] },
    ]);
    // An account with no mailbox is an answer, not an error.
    expect(await c.listInboxRules(TENANT, u2)).toEqual({ rows: [], complete: true, mailbox: false });
    // Privacy: the only mail-related path ever asked for is the rules of the inbox. No message is requested.
    const paths = graphCalls().map((c2) => c2.path);
    expect(paths.every((p) => !/\/messages|\/attachments|\/drive|\$value/.test(p))).toBe(true);
    expect(paths.filter((p) => p.includes("/mailFolders/")).every((p) => /\/mailFolders\/inbox\/messageRules$/.test(p))).toBe(true);
    expect(graphCalls().every((x) => x.method === "GET")).toBe(true);
    await expect(c.listInboxRules(TENANT, "../users")).rejects.toMatchObject({ kind: "input" });
  });

  it("inbox rules: every text condition is read, and a rule with no condition at all is known as such", async () => {
    // Reviewer scenario N4: hiding rules that do not use the subject, body or sender words.
    const t = fake.tenants.get(TENANT)!;
    t.inboxRules.set(u1, [
      { id: "from", displayName: "a", conditions: { fromAddresses: [{ name: "Security Alert", address: "security-alert@it-provider.example" }] }, actions: { permanentDelete: true } },
      { id: "header", displayName: "b", conditions: { headerContains: ["Security Alert"], recipientContains: ["Phishing"] }, actions: { delete: true } },
      { id: "sentto", displayName: "c", conditions: { sentToAddresses: [{ address: "password.reset@clinic.test" }] }, actions: { delete: true } },
      { id: "all", displayName: "d", actions: { delete: true } },
      { id: "flag", displayName: "e", conditions: { hasAttachments: true }, actions: { delete: true } },
      { id: "empty", displayName: "f", conditions: { subjectContains: [], hasAttachments: false }, actions: { delete: true } },
    ]);
    const rows = (await client().listInboxRules(TENANT, u1))!.rows;
    expect(rows.map((r) => [r.id, r.contains, r.people, r.hasConditions])).toEqual([
      ["from", [], ["security alert", "security-alert@it-provider.example"], true],
      ["header", ["security alert", "phishing"], [], true],
      ["sentto", [], ["password.reset@clinic.test"], true],
      ["all", [], [], false],
      ["flag", [], [], true],
      ["empty", [], [], false],
    ]);
    expect(rows.map((r) => { const s = classifyInboxRule(r, DOMAINS); return s && [s.actions.join(","), s.matchedWords.join(","), s.allMail]; })).toEqual([
      ["permanent_delete", "security alert", false],
      ["delete", "phishing,security alert", false],
      ["delete", "password reset", false],
      ["delete", "", true],
      null,
      ["delete", "", true],
    ]);
    // Nothing of the conditions is passed on: phrases of our own list only.
    expect(JSON.stringify(rows.map((r) => classifyInboxRule(r, DOMAINS)))).not.toMatch(/it-provider|clinic\.test/);
  });

  it("sign-ins Microsoft rates risky NOW: their own filter, newest first, so a verdict written late is read", async () => {
    const t = fake.tenants.get(TENANT)!;
    t.signIns = [
      event(1, 600, { riskLevelDuringSignIn: "high", riskState: "atRisk" }),
      event(2, 300),
      event(3, 200, { riskLevelDuringSignIn: "none", riskState: "confirmedCompromised" }),
      event(4, 100, { riskLevelDuringSignIn: "high", riskState: "remediated" }),
      event(5, 50, { riskLevelDuringSignIn: "medium", riskState: "atRisk", errorCode: 50126 }),
    ];
    const since = new Date(clock - 48 * 3600_000);
    const got = (await client().listSignIns(TENANT, since, { riskyOnly: true }))!;
    expect(got.complete).toBe(true);
    expect(got.rows.map((r) => [r.id, r.riskState])).toEqual([
      ["signin-3", "confirmedCompromised"],
      ["signin-1", "atRisk"],
    ]);
    const call = graphCalls().find((c) => c.path.endsWith("/auditLogs/signIns"))!;
    expect(call.query.get("$filter")).toBe(
      `createdDateTime ge ${since.toISOString()} and status/errorCode eq 0 and (riskState eq 'atRisk' or riskState eq 'confirmedCompromised')`,
    );
    expect(call.query.get("$orderby")).toBe("createdDateTime desc");
    // Cut at its page limit, what is left out is the OLDEST.
    expect((await client().listSignIns(TENANT, since, { riskyOnly: true, maxPages: 1 }))!.rows.map((r) => r.id)).toEqual(["signin-3", "signin-1"]);
    fake.pageSize = 1;
    expect((await client().listSignIns(TENANT, since, { riskyOnly: true, maxPages: 1 }))!).toMatchObject({ complete: false, rows: [{ id: "signin-3" }] });
  });

  it("inbox rules are read page by page to a bound, and a list that was cut says so", async () => {
    // Reviewer scenario I: ten ordinary rules, then the one that matters on the next page.
    const t = fake.tenants.get(TENANT)!;
    fake.pageSize = 10;
    const filing = Array.from({ length: 10 }, (_, i) => ({ id: `r${i}`, displayName: `Filing ${i}`, actions: { moveToFolder: "AAMkAGfolder" } }));
    t.inboxRules.set(u1, [...filing, { id: "r-last", displayName: "x", actions: { redirectTo: ["drop@evil.example"] } }]);
    const c = client();
    const whole = (await c.listInboxRules(TENANT, u1, { maxPages: 10 }))!;
    expect(whole).toMatchObject({ complete: true, mailbox: true });
    expect(whole.rows).toHaveLength(11);
    expect(whole.rows[10]).toMatchObject({ id: "r-last", redirectTo: ["drop@evil.example"] });
    expect(graphCalls().filter((x) => x.path.endsWith("/messageRules")).map((x) => x.query.get("$skiptoken"))).toEqual([null, "10"]);
    // One page only: the caller is told the list did not end there.
    const first = (await c.listInboxRules(TENANT, u1, { maxPages: 1 }))!;
    expect(first.rows).toHaveLength(10);
    expect(first.complete).toBe(false);
    expect(first.error).toBeUndefined();
  });

  it("every entry of a rule's lists is read up to a bound; a longer list marks the rule as cut", async () => {
    const t = fake.tenants.get(TENANT)!;
    const colleagues = Array.from({ length: 64 }, (_, i) => `c${i}@clinic.test`);
    t.inboxRules.set(u1, [
      { id: "wide", displayName: "wide", actions: { forwardTo: [...colleagues, "drop@evil.example"] } },
      { id: "huge", displayName: "huge", actions: { redirectTo: Array.from({ length: RULE_LIST_MAX + 1 }, (_, i) => `p${i}@clinic.test`) } },
      { id: "wordy", displayName: "wordy", conditions: { subjectContains: Array.from({ length: RULE_LIST_MAX + 5 }, (_, i) => `w${i}`) }, actions: { delete: true } },
    ]);
    const got = (await client().listInboxRules(TENANT, u1))!;
    expect(got.rows[0]!.forwardTo).toHaveLength(65);
    expect(got.rows[0]!.forwardTo[64]).toBe("drop@evil.example");
    expect(got.rows[0]!.truncated).toEqual([]);
    expect(got.rows[1]!.redirectTo).toHaveLength(RULE_LIST_MAX);
    expect(got.rows[1]!.truncated).toEqual(["recipients"]);
    expect(got.rows[2]!.contains).toHaveLength(RULE_LIST_MAX);
    expect(got.rows[2]!.truncated).toEqual(["conditions"]);
    // The 65th recipient is judged; the cut rules are reported rather than passed as clean.
    expect(got.rows.map((r) => classifyInboxRule(r, DOMAINS)?.oversize ?? null)).toEqual([[], ["recipients"], ["conditions"]]);
    expect(classifyInboxRule(got.rows[0]!, DOMAINS)!.forwardDomains).toEqual(["evil.example"]);
  });

  it("a rule or application name that ends in half an emoji arrives well formed", async () => {
    const t = fake.tenants.get(TENANT)!;
    const sp = randomUUID();
    t.inboxRules.set(u1, [
      { id: "split", displayName: "a".repeat(255) + "\u{1F600}", actions: { forwardTo: ["x@evil.example"] } },
      { id: "lone", displayName: "Invoices \ud83d", actions: { forwardTo: ["x@evil.example"] } },
    ]);
    t.servicePrincipals = [{ id: sp, appId: randomUUID(), appDisplayName: "b".repeat(255) + "\u{1F600}" }];
    t.signIns = [event(1, 5, { city: "c".repeat(127) + "\u{1F600}", appDisplayName: "\udc00App" })];
    const c = client();
    const rules = (await c.listInboxRules(TENANT, u1))!.rows;
    const names = [...rules.map((r) => r.displayName), (await c.getServicePrincipal(TENANT, sp))!.appDisplayName];
    const s = (await c.listSignIns(TENANT, new Date(clock - 3600_000)))!.rows[0]!;
    for (const n of [...names, s.city, s.appDisplayName]) expect(n.isWellFormed()).toBe(true);
    expect(names).toEqual(["a".repeat(255), "Invoices ?", "b".repeat(255)]);
    expect([s.city, s.appDisplayName]).toEqual(["c".repeat(127), "?App"]);
  });

  it("consents and applications", async () => {
    const t = fake.tenants.get(TENANT)!;
    const sp = randomUUID();
    const appId = randomUUID();
    t.permissionGrants = [
      { id: "g1", clientId: sp, consentType: "Principal", principalId: u1, scope: "Mail.Read" },
      { id: "g2", clientId: sp, consentType: "AllPrincipals", scope: "User.Read" },
      { id: "g3", clientId: sp, consentType: "Principal", principalId: u2, scope: "Files.Read" },
    ];
    t.servicePrincipals = [{ id: sp, appId, appDisplayName: "Mail\u0009Helper" }];
    const c = client();
    const got = (await c.listPermissionGrants(TENANT))!;
    expect(got.complete).toBe(true);
    expect(got.rows).toEqual([
      { id: "g1", clientId: sp, consentType: "Principal", principalId: u1, scope: "Mail.Read" },
      { id: "g2", clientId: sp, consentType: "AllPrincipals", principalId: null, scope: "User.Read" },
      { id: "g3", clientId: sp, consentType: "Principal", principalId: u2, scope: "Files.Read" },
    ]);
    const found = (await c.getServicePrincipal(TENANT, sp))!;
    expect(found).toMatchObject({ id: sp, appId, verifiedPublisherId: null });
    expect(found.appDisplayName).not.toContain("\u0009");
    expect(classifyConsent(got.rows[0]!, found, TENANT)).toMatchObject({ principalId: u1, appId, scopes: ["Mail.Read"] });
    t.servicePrincipals[0]!.verifiedPublisherId = "7654321";
    expect(classifyConsent(got.rows[0]!, (await c.getServicePrincipal(TENANT, sp))!, TENANT)).toBeNull();
    expect(await c.getServicePrincipal(TENANT, randomUUID())).toBeNull();
    expect((await client().listPermissionGrants(TENANT, { maxPages: 1 }))!).toMatchObject({ complete: false });
  });

  it("the verified domains are all of them or an error: never a shorter list", async () => {
    const t = fake.tenants.get(TENANT)!;
    t.domains = Array.from({ length: 7 }, (_, i) => ({ id: `d${i}.test`, isVerified: true }));
    expect(await client().listVerifiedDomains(TENANT)).toHaveLength(7);
    await expect(client().listVerifiedDomains(TENANT, { maxPages: 2 })).rejects.toMatchObject({ kind: "protocol" });
    let n = 0;
    fake.intercept = (call) => (call.path.endsWith("/domains") && n++ >= 1 ? { status: 503 } : undefined);
    await expect(client({ maxRetries: 0 }).listVerifiedDomains(TENANT)).rejects.toMatchObject({ status: 503 });
  });
});
