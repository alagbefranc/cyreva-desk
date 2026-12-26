/**
 * What a manager has typed into "Ask for help" and not yet sent.
 *
 * Kept in this module's memory and nowhere else, so that a sign-in that
 * ends while they write (a revoked token, 15 minutes without a key pressed)
 * does not throw the text away: after signing in again in the same tab the
 * form has it back. It is not a secret, but it is one person's words: it is
 * dropped when they sign out themselves, when someone else signs in, and by
 * a reload or a closed tab, like everything else here.
 */
export interface TicketDraft {
  subject: string;
  details: string;
  category: string;
  priority: string;
  device: string;
}

let ticketDraft: TicketDraft | null = null;

export function saveTicketDraft(d: TicketDraft): void {
  ticketDraft = d.subject === "" && d.details === "" ? null : { ...d };
}
export function readTicketDraft(): TicketDraft | null {
  return ticketDraft === null ? null : { ...ticketDraft };
}
export function clearDrafts(): void {
  ticketDraft = null;
}
