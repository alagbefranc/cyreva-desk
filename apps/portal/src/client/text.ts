/**
 * Checks of what a manager types into a help request, before it is sent.
 * The API checks again and has the final word (ticketSubjectOk, ticketBodyOk
 * in services/api/src/tickets.ts); these only save a round trip and give a
 * clearer message.
 */
import { S } from "./strings.ts";

export const SUBJECT_MAX_CHARS = 200;
export const BODY_MAX_BYTES = 8000;

const SUBJECT_FORBIDDEN = /[\u0000-\u001f\u007f-\u009f\u2028\u2029\u202a-\u202e\u2066-\u2069]/u;
const BODY_FORBIDDEN = /[\u0000-\u0008\u000b\u000c\u000e-\u001f\u007f-\u009f\u2028\u2029\u202a-\u202e\u2066-\u2069]|\r(?!\n)/u;

export const utf8Bytes = (s: string) => new TextEncoder().encode(s).length;

/** A browser's textarea gives lone line feeds; a pasted carriage return is made one. */
export const normalBody = (s: string) => s.replace(/\r\n?/g, "\n");

export function subjectProblem(subject: string): string | null {
  if (subject.trim() === "") return S.tickets.subjectMissing;
  if (subject.length > SUBJECT_MAX_CHARS) return S.tickets.subjectTooLong;
  if (SUBJECT_FORBIDDEN.test(subject)) return S.tickets.badCharacters;
  return null;
}

export function bodyProblem(body: string): string | null {
  // The API's limit is 8000 on the string's length and on its bytes.
  if (body.length > BODY_MAX_BYTES || utf8Bytes(body) > BODY_MAX_BYTES) return S.tickets.bodyTooLong;
  if (BODY_FORBIDDEN.test(body)) return S.tickets.badCharacters;
  return null;
}
