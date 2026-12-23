/**
 * Unit tests for the documentation navigation tree (lib/navigation.ts).
 *
 * Verifies that every navigation entry resolves to an existing documentation
 * file, that there are no duplicate slugs/hrefs, and that item ordering is
 * deterministic and stable.
 */
import fs from 'fs';
import path from 'path';
import { getFlatNavItems, navigation } from '@/lib/navigation';
import { getDocFilePath } from '@/lib/mdx';

describe('navigation', () => {
  it('defines non-empty sections with titled children', () => {
    expect(navigation.length).toBeGreaterThan(0);
    for (const section of navigation) {
      expect(typeof section.title).toBe('string');
      expect(section.title.length).toBeGreaterThan(0);
      expect(Array.isArray(section.children)).toBe(true);
      expect(section.children!.length).toBeGreaterThan(0);
    }
  });

  it('resolves every nav entry to an existing file in frontend/content/docs or the docs index', () => {
    const items = getFlatNavItems();
    expect(items.length).toBeGreaterThan(0);

    for (const item of items) {
      expect(item.href.startsWith('/docs')).toBe(true);

      if (item.href === '/docs') {
        const docsIndexPage = path.join(process.cwd(), 'app', 'docs', 'page.tsx');
        expect(fs.existsSync(docsIndexPage)).toBe(true);
        continue;
      }

      const slug = item.href.replace(/^\/docs\//, '');
      expect(slug.length).toBeGreaterThan(0);

      const filePath = getDocFilePath(slug);
      expect(filePath).not.toBeNull();
      expect(fs.existsSync(filePath!)).toBe(true);
    }
  });

  it('contains no duplicate slugs or hrefs', () => {
    const items = getFlatNavItems();
    const seenHrefs = new Set<string>();
    const seenSlugs = new Set<string>();

    for (const item of items) {
      expect(seenHrefs.has(item.href)).toBe(false);
      seenHrefs.add(item.href);

      const slug = item.href === '/docs' ? '' : item.href.replace(/^\/docs\//, '');
      expect(seenSlugs.has(slug)).toBe(false);
      seenSlugs.add(slug);
    }
  });

  it('preserves stable, deterministic ordering matching the navigation tree', () => {
    const first = getFlatNavItems();
    const second = getFlatNavItems();

    expect(first).toEqual(second);

    const expected: { title: string; href: string }[] = [];
    for (const section of navigation) {
      for (const child of section.children ?? []) {
        if (child.href) {
          expected.push({ title: child.title, href: child.href });
        }
      }
    }

    expect(first).toEqual(expected);
    expect(first[0]).toEqual({ title: 'Introduction', href: '/docs' });
  });
});
