/**
 * Reading a list the API pages (`after`, `total`, `hasMore`, `nextAfter`).
 *
 * A screen keeps a number of pages, not rows: every load reads that many
 * pages again from the first, so what is shown is never an old page kept
 * beside a new one. "Show older" adds one to the number.
 */
import { apiGet } from "./api.ts";
import { isUuid, type Page } from "./decode.ts";

/** The most pages one load will read: 5,000 rows at 100 a page. Beyond that the screen says rows are not shown. */
export const MAX_PAGES = 50;

/**
 * Reads up to `pages` pages. `path` already holds its query (`?status=…&limit=…`).
 * `stop` ends the reading early (a search for one row).
 */
export async function readPages<T extends { id: string }>(
  path: string,
  pages: number,
  decode: (v: unknown) => Page<T>,
  stop: (rows: T[]) => boolean = () => false,
): Promise<Page<T>> {
  const rows: T[] = [];
  const seen = new Set<string>();
  let dropped = 0;
  let total: number | null = null;
  let hasMore = false;
  let next: string | null = null;
  for (let i = 0; i < Math.min(Math.max(pages, 1), MAX_PAGES); i++) {
    if (i > 0 && (next === null || !isUuid(next))) break;
    const page: Page<T> = decode(await apiGet(i === 0 ? path : `${path}&after=${next}`));
    // A row can move between two reads; it is shown once.
    for (const row of page.rows) {
      if (seen.has(row.id)) continue;
      seen.add(row.id);
      rows.push(row);
    }
    dropped += page.dropped;
    total = page.total;
    hasMore = page.hasMore;
    next = page.nextAfter;
    if (!hasMore || stop(page.rows)) break;
  }
  return { rows, dropped, total, hasMore, nextAfter: next };
}

/** How many rows exist that are not shown, or null when the API gave no total. */
export function hiddenCount(page: { rows: unknown[]; dropped: number; total: number | null; hasMore: boolean }): number | null {
  if (page.total === null) return null;
  return Math.max(page.total - page.rows.length - page.dropped, 0);
}
