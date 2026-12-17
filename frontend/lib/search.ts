export interface SearchIndexEntry {
  id: string;
  type: "doc" | "api" | "nav";
  title: string;
  content: string;
  href: string;
  section: string;
  crate?: string;
  module?: string;
  kind?: string;
}

export interface SearchResult extends SearchIndexEntry {
  score: number;
}

function normalize(value: string): string {
  return value.toLowerCase().replace(/\s+/g, " ").trim();
}

function scoreTerm(term: string, entry: SearchIndexEntry): number {
  const title = normalize(entry.title);
  const section = normalize(entry.section);
  const content = normalize(entry.content);
  const href = normalize(entry.href);

  if (title === term) return 120;
  if (title.startsWith(term)) return 90;
  if (title.includes(term)) return 70;
  if (section.includes(term)) return 45;
  if (href.includes(term)) return 30;
  if (content.includes(term)) return 20;
  return 0;
}

/**
 * Search index entries. Every query term must match at least one field
 * (keyword matching). Results are ranked by score and title length.
 */
export function searchEntries(
  query: string,
  entries: SearchIndexEntry[],
  limit = 30
): SearchResult[] {
  const terms = normalize(query).split(" ").filter(Boolean);
  if (terms.length === 0) return [];

  const results: SearchResult[] = [];
  for (const entry of entries) {
    let score = 0;
    let matchedAll = true;
    for (const term of terms) {
      const termScore = scoreTerm(term, entry);
      if (termScore === 0) {
        matchedAll = false;
        break;
      }
      score += termScore;
    }
    if (!matchedAll) continue;
    // Prefer nav docs and API items in ties, then shorter titles.
    if (entry.type === "nav") score += 5;
    results.push({ ...entry, score: score * 1000 - entry.title.length });
  }

  results.sort((a, b) => b.score - a.score || a.title.localeCompare(b.title));
  return results.slice(0, limit);
}

/**
 * Split text into segments so matched query terms can be highlighted.
 */
export function splitHighlight(
  text: string,
  query: string
): { text: string; match: boolean }[] {
  const terms = Array.from(
    new Set(normalize(query).split(" ").filter(Boolean))
  ).sort((a, b) => b.length - a.length);
  if (terms.length === 0 || !text) return [{ text, match: false }];

  const lower = text.toLowerCase();
  const segments: { text: string; match: boolean }[] = [];
  let cursor = 0;

  while (cursor < text.length) {
    let earliest = -1;
    let matchLength = 0;
    for (const term of terms) {
      const idx = lower.indexOf(term, cursor);
      if (idx === -1) continue;
      if (earliest === -1 || idx < earliest) {
        earliest = idx;
        matchLength = term.length;
      }
    }
    if (earliest === -1) {
      segments.push({ text: text.slice(cursor), match: false });
      break;
    }
    if (earliest > cursor) {
      segments.push({ text: text.slice(cursor, earliest), match: false });
    }
    segments.push({
      text: text.slice(earliest, earliest + matchLength),
      match: true,
    });
    cursor = earliest + matchLength;
  }

  return segments.filter((segment) => segment.text.length > 0);
}
