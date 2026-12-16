/**
 * Tests for the Next.js sitemap generator (app/sitemap.ts).
 *
 * Verifies that every navigation entry appears in the generated sitemap,
 * URLs are unique and well-formed, and lastModified is populated where available.
 */
import sitemap from '@/app/sitemap';
import { getFlatNavItems, navigation, type NavItem } from '@/lib/navigation';
import { getDocFilePath } from '@/lib/mdx';

function collectAllNavHrefs(items: NavItem[]): string[] {
  const hrefs: string[] = [];
  for (const item of items) {
    if (item.href) {
      hrefs.push(item.href);
    }
    if (item.children) {
      hrefs.push(...collectAllNavHrefs(item.children));
    }
  }
  return hrefs;
}

describe('sitemap', () => {
  it('includes every navigation entry', () => {
    const entries = sitemap();
    const urls = new Set(entries.map((entry) => entry.url));

    const navHrefs = collectAllNavHrefs(navigation);
    const flatHrefs = getFlatNavItems().map((item) => item.href);

    expect(navHrefs.length).toBeGreaterThan(0);
    expect(navHrefs).toEqual(flatHrefs);

    for (const href of navHrefs) {
      const matched = Array.from(urls).some((url) => url.endsWith(href));
      expect(matched).toBe(true);
    }
  });

  it('includes top-level routes without duplicates', () => {
    const entries = sitemap();
    const urls = entries.map((entry) => entry.url);

    expect(new Set(urls).size).toBe(urls.length);
    expect(urls.some((url) => /^https?:\/\/[^/]+$/.test(url))).toBe(true);
    expect(urls.some((url) => url.endsWith('/tools/gas-calculator'))).toBe(true);
  });

  it('populates lastModified where backing files are available', () => {
    const entries = sitemap();
    const entriesWithLastModified = entries.filter(
      (entry) =>
        entry.lastModified !== undefined &&
        !Number.isNaN(new Date(entry.lastModified).getTime())
    );

    expect(entriesWithLastModified.length).toBeGreaterThan(0);

    for (const item of getFlatNavItems()) {
      if (!item.href.startsWith('/docs/')) continue;
      const slug = item.href.slice('/docs/'.length);
      if (getDocFilePath(slug)) {
        const entry = entries.find((e) => e.url.endsWith(item.href));
        expect(entry).toBeDefined();
        expect(entry?.lastModified).toBeDefined();
        expect(Number.isNaN(new Date(entry!.lastModified!).getTime())).toBe(
          false
        );
      }
    }
  });
});
