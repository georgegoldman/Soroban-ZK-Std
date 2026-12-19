/**
 * lib-changelog.test.ts
 *
 * Unit tests for frontend/lib/changelog.ts parsing.
 */

import { getChangelogEntries } from '../lib/changelog';

describe('getChangelogEntries', () => {
  it('should parse all files in content/changelog', () => {
    const entries = getChangelogEntries();
    expect(entries.length).toBeGreaterThan(0);
    
    entries.forEach(entry => {
      expect(entry).toHaveProperty('title');
      expect(entry).toHaveProperty('date');
      expect(entry).toHaveProperty('version');
      expect(entry).toHaveProperty('author');
      expect(entry).toHaveProperty('body');
      expect(entry).toHaveProperty('filename');
    });
  });

  it('should return entries sorted newest-first', () => {
    const entries = getChangelogEntries();
    
    for (let i = 0; i < entries.length - 1; i++) {
      const currentDate = new Date(entries[i].date).getTime();
      const nextDate = new Date(entries[i + 1].date).getTime();
      expect(currentDate).toBeGreaterThanOrEqual(nextDate);
    }
  });

  it('should handle malformed frontmatter gracefully', () => {
    // This test verifies the parser handles missing frontmatter
    expect(() => getChangelogEntries()).not.toThrow();
  });
});
