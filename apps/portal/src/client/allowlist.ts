/** The allow-list editor's text, one entry per line, and what a save would change. */

export const ALLOW_MAX_ENTRIES = 32;

export interface ParsedAllowList {
  /** As the API will store them: trimmed, lower-case, without repeats, in the order typed. */
  entries: string[];
  /** For entry i (0-based, in the order SENT, repeats included): the line it was typed on (1-based). */
  lines: number[];
  /** Exactly what is sent: one string per non-empty line. */
  sent: string[];
}

export function parseAllowList(text: string): ParsedAllowList {
  const sent: string[] = [];
  const lines: number[] = [];
  const entries: string[] = [];
  text.split(/\r\n|\r|\n/).forEach((raw, i) => {
    const entry = raw.trim().toLowerCase();
    if (entry === "") return;
    sent.push(entry);
    lines.push(i + 1);
    if (!entries.includes(entry)) entries.push(entry);
  });
  return { entries, lines, sent };
}

export interface AllowListChange {
  added: string[];
  removed: string[];
  kept: string[];
}

export function allowListChange(current: readonly string[], next: readonly string[]): AllowListChange {
  return {
    added: next.filter((e) => !current.includes(e)),
    removed: current.filter((e) => !next.includes(e)),
    kept: next.filter((e) => current.includes(e)),
  };
}

/**
 * The API names a bad entry by its position: "allow entry 3: not a valid
 * network". This is the one piece of server error text the portal reads, and
 * only the number: it becomes the line the manager typed that entry on.
 */
export function badEntryLine(serverError: string, parsed: ParsedAllowList): number | null {
  const m = /^allow entry ([0-9]{1,3}): /.exec(serverError);
  if (!m) return null;
  return parsed.lines[Number(m[1]) - 1] ?? null;
}
