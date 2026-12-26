/**
 * The account takeover rules that are judged from one thing read from
 * Graph: an inbox rule, a consent. Pure functions over
 * the data tables below; no scoring, no model, no I/O.
 *
 * Each function answers "is this a signal, and what are its facts?". It does
 * not choose a severity: the database derives that from the facts
 * (account_signal_severity, migration 0010), so the connector's database
 * role cannot pick one. The two sign-in rules are not here at all: Microsoft's
 * risk verdict is a closed-list value that the same database table judges,
 * and impossible travel needs the account's history, which only the database
 * holds (connector_account_signals).
 *
 * Every fact returned is a value from a closed list, a domain name, or one
 * of OUR phrases. The only free text is a rule's or an application's name,
 * which the tenant wrote: it is passed on as data and never read.
 */
import { createHash } from "node:crypto";
import type { InboxRule, PermissionGrant, ServicePrincipal } from "./graph.ts";

// Data --------------------------------------------------------------------------

/**
 * What an intruder's hiding rule looks for, so that the warnings about the
 * intrusion never reach the mailbox owner. A TIGHT list, matched as whole
 * words or whole phrases of a rule's own text conditions (subject, body,
 * sender, header, recipient), ignoring case and punctuation: never as
 * substrings. In the names and addresses of its "from" and "sent to" lists
 * only the phrases of more than one word are matched (matchedPhrases). So
 * "Coronavirus update", "Social Security statement", "antivirus renewal", a
 * sender called helpdesk@... and a newsletter from newsletter@mfa.org match
 * nothing, and ordinary filing rules are left alone. A rule that deletes mail on one of these acts alone (the policy
 * table in migration 0010), which is why single everyday words ("virus",
 * "security", "password", "helpdesk", "fraud") are not on it.
 *
 * Lower case, and only a-z, 0-9, space and "-" (they are stored in the
 * alert, at most 32 bytes each).
 */
export const SECURITY_PHRASES: readonly string[] = [
  "phishing",
  "phish",
  "phished",
  "hacked",
  "hacker",
  "compromised",
  "malware",
  "ransomware",
  "scam",
  "spoofed",
  "mfa",
  "2fa",
  "security alert",
  "security warning",
  "fraud alert",
  "suspicious activity",
  "suspicious sign-in",
  "suspicious email",
  "unusual sign-in",
  "unusual activity",
  "sign-in attempt",
  "new sign-in",
  "password reset",
  "password changed",
  "reset your password",
  "verification code",
  "security code",
  "was this you",
  "did you send",
];

/**
 * Delegated scopes that give an application a person's mail or files: an
 * exact name, or any name starting with an entry that ends in ".".
 */
export const MAIL_FILE_SCOPES: readonly string[] = [
  "Mail.",
  "MailboxSettings.ReadWrite",
  "Files.",
  "Sites.",
  "full_access_as_user",
  "EWS.",
  "IMAP.",
  "POP.",
];

/**
 * Tenants whose applications are not treated as "unverified" although they
 * carry no verified publisher: Microsoft's own. FROM MEMORY, to be checked
 * (ADR 0010): the Microsoft services tenant and Microsoft's corporate tenant.
 * The clinic's own tenant is trusted the same way, per clinic (classifyConsent).
 */
export const TRUSTED_APP_OWNER_TENANTS: readonly string[] = [
  "f8cdef31-a31e-4b4a-93e4-5f571e91255a",
  "72f988bf-86f1-41af-91ab-2d7cd011db47",
];

const MAX_DOMAINS = 8;
const MAX_WORDS = 16;
const MAX_SCOPES = 64;
/** The scope list as it is stored: names joined by spaces, at most this many bytes (alert_detail_ok, migration 0010). */
const MAX_SCOPES_BYTES = 2048;

function sha256(...parts: string[]): string {
  return createHash("sha256").update(parts.join("\n")).digest("hex");
}

// Inbox rules -------------------------------------------------------------------

/**
 * The domains of the addresses that are outside the tenant: not one of its
 * verified domains (exact match; a subdomain that is not itself verified is
 * outside). An entry that is not an SMTP address (an internal directory
 * name) is not counted. Sorted, without repeats.
 */
export function externalDomains(addresses: readonly string[], verifiedDomains: readonly string[]): string[] {
  const own = new Set(verifiedDomains.map((d) => d.toLowerCase()));
  const out = new Set<string>();
  for (const a of addresses) {
    const at = a.lastIndexOf("@");
    if (at <= 0) continue;
    const domain = a.slice(at + 1).trim().toLowerCase().replace(/\.$/, "");
    if (!/^[a-z0-9.-]{1,253}$/.test(domain)) {
      // Not a name we can store: still outside. Recorded under a fixed word.
      out.add("unreadable.invalid");
      continue;
    }
    if (!own.has(domain)) out.add(domain);
  }
  return [...out].sort();
}

/**
 * The addresses themselves that are outside the tenant, lower case, sorted,
 * without repeats. Used for a rule's fingerprint only (as a hash): no
 * address is passed on or stored.
 */
export function externalAddresses(addresses: readonly string[], verifiedDomains: readonly string[]): string[] {
  const out = new Set<string>();
  for (const a of addresses) {
    if (externalDomains([a], verifiedDomains).length > 0) out.add(a.trim().toLowerCase());
  }
  return [...out].sort();
}

const tokens = (s: string): string[] => s.toLowerCase().split(/[^a-z0-9]+/).filter((t) => t !== "");
const PHRASE_TOKENS: readonly (readonly string[])[] = SECURITY_PHRASES.map(tokens);

/**
 * Which SECURITY_PHRASES the conditions contain as whole words: the phrase's
 * words, in order and next to each other, each a whole word of the
 * condition. "virus" inside "coronavirus" is not a word.
 *
 * `people` is the names and addresses of a rule's "from" and "sent to"
 * lists. Only the phrases of more than one word are looked for there: a
 * single word such as "mfa", "2fa" or "scam" is part of many ordinary
 * senders' names and domains (newsletter@mfa.org, "Acme 2FA app offers"),
 * and "delete everything from this sender" is how staff silence them.
 */
export function matchedPhrases(conditions: readonly string[], people: readonly string[] = []): string[] {
  const lists = conditions.map(tokens);
  const names = people.map(tokens);
  return SECURITY_PHRASES.filter((_, i) => {
    const phrase = PHRASE_TOKENS[i]!;
    const within = (words: string[]) => {
      for (let at = 0; at + phrase.length <= words.length; at++) {
        if (phrase.every((w, k) => words[at + k] === w)) return true;
      }
      return false;
    };
    return lists.some(within) || (phrase.length > 1 && names.some(within));
  });
}

export type InboxRuleAction =
  | "forward"
  | "forward_as_attachment"
  | "redirect"
  | "delete"
  | "permanent_delete"
  | "mark_read"
  | "move_hidden"
  | "move";

export interface InboxRuleSignal {
  /**
   * SHA-256 over the rule's id and what it does: its actions, where mail
   * goes (the outside domains, and a hash of the outside addresses
   * themselves), which phrases it matches, what could not be read, and
   * whether it has any condition at all. A rule changed in one of those is
   * a new one: another outside recipient, at a new domain or at one already
   * used, and a rule whose conditions were all removed so that it covers
   * all mail. A rule that was renamed, or whose conditions changed without
   * changing the phrases matched, or whose inside recipients changed, is
   * the same one and is not reported again.
   */
  fingerprint: string;
  /** Tenant-written. Data, never read. */
  name: string;
  actions: InboxRuleAction[];
  /** Outside domains mail is sent on to. Domains only, never an address. */
  forwardDomains: string[];
  /** Which SECURITY_PHRASES the rule's conditions contain. Never the conditions. */
  matchedWords: string[];
  /** What could not be read to its end. Empty for every ordinary rule. */
  oversize: ("recipients" | "conditions" | "rules")[];
  /** The rule deletes or permanently deletes and has no condition at all: it applies to every message. */
  allMail: boolean;
}

export interface InboxRuleOptions {
  /**
   * Ids of this mailbox's folders that are known to hide mail (Deleted
   * Items, Junk, RSS Feeds, Conversation History, Archive). A move to one of
   * them is "move_hidden", which hides; a move anywhere else is "move",
   * which is ordinary filing. The connector has no way to learn these ids
   * today without a mail permission it must not ask for (ADR 0010), so it
   * passes none and every move is "move".
   */
  hidingFolderIds?: ReadonlySet<string>;
}

/**
 * The facts of an enabled inbox rule that is worth reporting. Which of them
 * leads to anything is the database's policy table (account_signal_severity,
 * migration 0010), not this function's:
 *   - it forwards or redirects mail to an address outside the tenant's
 *     verified domains;
 *   - it deletes, permanently deletes, marks as read or moves mail, and one
 *     of its text conditions holds one of SECURITY_PHRASES (or its "from"
 *     or "sent to" list holds one of more than one word);
 *   - it deletes or permanently deletes with no condition at all: every
 *     message, the security mail with it;
 *   - one of its lists was too long to read to the end (it is then reported
 *     as "too large to read fully", never passed as clean, and keeps the
 *     actions it is known to have).
 * Anything else is not a signal: a rule that files newsletters or helpdesk
 * mail, one that forwards to a colleague, one that deletes by an ordinary
 * word, a disabled rule.
 */
export function classifyInboxRule(
  rule: InboxRule,
  verifiedDomains: readonly string[],
  options: InboxRuleOptions = {},
): InboxRuleSignal | null {
  if (!rule.isEnabled) return null;
  const recipients = [...rule.forwardTo, ...rule.forwardAsAttachmentTo, ...rule.redirectTo];
  const forwards = externalDomains(recipients, verifiedDomains);
  const takesAway = rule.delete || rule.permanentDelete || rule.markAsRead || rule.moveToFolder !== null;
  const matched = takesAway ? matchedPhrases(rule.contains, rule.people) : [];
  const oversize = [...rule.truncated].sort();
  // No condition at all, and it deletes: every message goes, the security mail with it.
  const deletesAll = !rule.hasConditions && (rule.delete || rule.permanentDelete);
  if (forwards.length === 0 && matched.length === 0 && oversize.length === 0 && !deletesAll) return null;

  // A rule that could not be read to its end keeps what it is known to do,
  // so that it is on record with it and can count beside another kind of
  // signal: its forwards when the recipients were cut (one beyond the cut
  // may be outside), its deleting, marking and moving when the conditions were.
  const cutRecipients = rule.truncated.includes("recipients");
  const cutConditions = rule.truncated.includes("conditions");
  const outside = (list: readonly string[]) => externalDomains(list, verifiedDomains).length > 0 || (cutRecipients && list.length > 0);
  const actions: InboxRuleAction[] = [];
  if (outside(rule.forwardTo)) actions.push("forward");
  if (outside(rule.forwardAsAttachmentTo)) actions.push("forward_as_attachment");
  if (outside(rule.redirectTo)) actions.push("redirect");
  if (matched.length > 0 || cutConditions || deletesAll) {
    if (rule.delete) actions.push("delete");
    if (rule.permanentDelete) actions.push("permanent_delete");
  }
  if (matched.length > 0 || cutConditions) {
    if (rule.markAsRead) actions.push("mark_read");
    if (rule.moveToFolder !== null) actions.push(options.hidingFolderIds?.has(rule.moveToFolder) ? "move_hidden" : "move");
  }
  return {
    fingerprint: sha256(
      "rule",
      rule.id,
      actions.join(","),
      forwards.join(","),
      matched.join(","),
      oversize.join(","),
      // The outside addresses as a hash only: a recipient added or swapped at a domain already used is a new rule.
      sha256(...externalAddresses(recipients, verifiedDomains)),
      rule.hasConditions ? "conditions" : "all-mail",
    ),
    name: rule.displayName,
    actions,
    forwardDomains: forwards.slice(0, MAX_DOMAINS),
    matchedWords: matched.slice(0, MAX_WORDS),
    oversize,
    allMail: deletesAll,
  };
}

/**
 * What is reported, once, for a mailbox whose list of rules was longer than
 * a reading gets through: the rules beyond that point were not looked at.
 */
export function rulesNotReadToEnd(accountId: string): InboxRuleSignal {
  return {
    fingerprint: sha256("rules-not-read-to-end", accountId.toLowerCase()),
    name: "",
    actions: [],
    forwardDomains: [],
    matchedWords: [],
    oversize: ["rules"],
    allMail: false,
  };
}

// Application consents ----------------------------------------------------------

export interface ConsentSignal {
  fingerprint: string;
  /** The user who consented (directory id). */
  principalId: string;
  /** Tenant- or publisher-written. Data, never read. */
  appName: string;
  appId: string;
  /**
   * The grant's mail and file scopes first, then the rest; at most 64, and
   * cut so that the names joined by spaces fit in 2048 bytes: a list that
   * did not fit would be refused by the database and the alert lost with it.
   */
  scopes: string[];
}

export function isMailOrFileScope(scope: string): boolean {
  return MAIL_FILE_SCOPES.some((m) => (m.endsWith(".") ? scope.startsWith(m) : scope === m));
}

/** A grant worth looking its application up for: one user's, with a mail or file scope. */
export function consentNeedsLookup(grant: PermissionGrant): boolean {
  return grant.consentType === "Principal" && grant.principalId !== null && grant.scope.split(/\s+/).some(isMailOrFileScope);
}

/**
 * One user's consent to an application that has no verified publisher (and
 * is neither Microsoft's own nor registered in the clinic's own tenant) for
 * scopes that reach mail or files.
 * Not a signal: a verified publisher; an application the clinic or its IT
 * provider registered in the clinic's own tenant (`tenantId`), which
 * normally has no verified publisher; scopes such as User.Read or openid
 * alone; and a tenant-wide grant (an administrator's decision about the
 * whole organisation; it has no single account to act on).
 */
export function classifyConsent(grant: PermissionGrant, app: ServicePrincipal, tenantId: string): ConsentSignal | null {
  if (grant.consentType !== "Principal" || grant.principalId === null) return null;
  if (app.verifiedPublisherId !== null) return null;
  if (app.appOwnerOrganizationId !== null) {
    if (TRUSTED_APP_OWNER_TENANTS.includes(app.appOwnerOrganizationId)) return null;
    if (app.appOwnerOrganizationId === tenantId.toLowerCase()) return null;
  }
  const all = [...new Set(grant.scope.split(/\s+/).filter((s) => /^[A-Za-z0-9_.:/-]{1,128}$/.test(s)))].sort();
  const reach = all.filter(isMailOrFileScope);
  if (reach.length === 0 || app.appId === "") return null;
  const scopes: string[] = [];
  let bytes = 0;
  for (const scope of [...reach, ...all.filter((s) => !isMailOrFileScope(s))]) {
    // Scope names are ASCII (the pattern above), so length is bytes.
    if (scopes.length >= MAX_SCOPES || bytes + scope.length + (scopes.length > 0 ? 1 : 0) > MAX_SCOPES_BYTES) break;
    bytes += scope.length + (scopes.length > 0 ? 1 : 0);
    scopes.push(scope);
  }
  return {
    fingerprint: sha256("grant", grant.id, all.join(" ")),
    principalId: grant.principalId,
    appName: app.appDisplayName,
    appId: app.appId,
    scopes,
  };
}
