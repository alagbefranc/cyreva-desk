/** Dates as the portal shows them: the browser's local time, with how long ago beside it. */
import { MONTHS, S } from "./strings.ts";

const two = (n: number) => String(n).padStart(2, "0");
export const clock = (d: Date) => `${two(d.getHours())}:${two(d.getMinutes())}`;

function dayNumber(d: Date): number {
  return Math.floor(new Date(d.getFullYear(), d.getMonth(), d.getDate()).getTime() / 86_400_000 + 0.5);
}

export function ago(d: Date, now: Date): string {
  const s = Math.floor((now.getTime() - d.getTime()) / 1000);
  if (s < 0) return "in the future";
  if (s < 60) return "just now";
  const unit = (n: number, one: string) => `${n} ${one}${n === 1 ? "" : "s"} ago`;
  if (s < 3600) return unit(Math.floor(s / 60), "minute");
  if (s < 86_400) return unit(Math.floor(s / 3600), "hour");
  return unit(Math.floor(s / 86_400), "day");
}

/** "today 14:05, 2 hours ago" · "yesterday 09:12, 1 day ago" · "3 Dec 2026 09:12, 23 days ago". */
export function when(d: Date | null, now: Date = new Date()): string {
  if (d === null) return S.unknownTime;
  const days = dayNumber(now) - dayNumber(d);
  const day = days === 0 ? "today" : days === 1 ? "yesterday" : `${d.getDate()} ${MONTHS[d.getMonth()]} ${d.getFullYear()}`;
  return `${day} ${clock(d)}, ${ago(d, now)}`;
}

/** A computer that has said nothing for this long is called silent on the Computers screen. */
export const SILENT_AFTER_MS = 2 * 86_400_000;

export type Silence = { kind: "never" } | { kind: "silent"; days: number } | null;

/**
 * Whether a computer is silent: it has never reported, or not for two days
 * or more. "Not cut off" says nothing about a computer nobody has heard
 * from, so the screen says the silence in words beside it.
 */
export function silence(lastSeenAt: Date | null, now: Date = new Date()): Silence {
  if (lastSeenAt === null) return { kind: "never" };
  const ms = now.getTime() - lastSeenAt.getTime();
  return ms >= SILENT_AFTER_MS ? { kind: "silent", days: Math.floor(ms / 86_400_000) } : null;
}
