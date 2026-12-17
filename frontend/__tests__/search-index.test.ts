import { execFileSync } from 'child_process';
import path from 'path';
import { pathToFileURL } from 'url';

const scriptUrl = pathToFileURL(
  path.join(process.cwd(), 'scripts', 'generate-search-index.mjs')
).href;

function runModule<T>(code: string): T {
  const output = execFileSync(process.execPath, ['--input-type=module', '-e', code], {
    encoding: 'utf8',
    env: { ...process.env, SCRIPT_URL: scriptUrl },
  });
  return JSON.parse(output) as T;
}

describe('generate-search-index script', () => {
  it('extracts MDX headings and excerpts', () => {
    const entries = runModule<
      { id: string; type: string; title: string; content: string; href: string }[]
    >(`
      const mod = await import(process.env.SCRIPT_URL);
      const source = [
        '---',
        'title: "Demo Page"',
        '---',
        '# Demo Page',
        '',
        'Intro paragraph with **bold** and \`code\`.',
        '',
        '## Setup Guide',
        '',
        'Install the package and configure it.',
      ].join('\\n');
      console.log(JSON.stringify(mod.extractDocEntries(source, 'demo')));
    `);

    expect(entries.length).toBeGreaterThanOrEqual(2);
    expect(entries[0]).toMatchObject({
      id: 'doc:demo',
      type: 'doc',
      title: 'Demo Page',
      href: '/docs/demo',
    });
    expect(entries[0].content).toContain('Intro paragraph with bold and code.');
    const setup = entries.find((e) => e.title.includes('Setup Guide'));
    expect(setup).toBeDefined();
    expect(setup!.href).toBe('/docs/demo#setup-guide');
    expect(setup!.content).toContain('Install the package');
  });

  it('extracts Rust API items with anchors and filters invalid input', () => {
    const result = runModule<{
      entries: { id: string; type: string; title: string; href: string; section: string }[];
      empty: unknown[];
    }>(`
      const mod = await import(process.env.SCRIPT_URL);
      const entries = mod.extractApiEntries({
        crates: [
          {
            name: 'crate-a',
            items: [
              {
                kind: 'fn',
                name: 'verify',
                doc: 'Verifies a proof.',
                signature: 'pub fn verify() -> bool',
                module: 'field',
                id: 'crate-a::field::verify',
              },
            ],
          },
        ],
      });
      console.log(JSON.stringify({
        entries,
        empty: mod.extractApiEntries(null),
      }));
    `);

    expect(result.entries).toHaveLength(1);
    expect(result.entries[0]).toMatchObject({
      id: 'api:crate-a::field::verify',
      type: 'api',
      title: 'verify',
      href: '/docs/api#crate-a-field-verify',
      section: 'crate-a::field',
    });
    expect(result.empty).toEqual([]);
  });

  it('writes a non-empty search-index.json with doc and api entries', () => {
    const scriptPath = path.join(process.cwd(), 'scripts', 'generate-search-index.mjs');
    const indexPath = path.join(process.cwd(), 'lib', 'search-index.json');
    execFileSync(process.execPath, [scriptPath], { stdio: 'pipe' });
    // eslint-disable-next-line @typescript-eslint/no-var-requires
    const index = require(indexPath);
    expect(index.version).toBe('1.0.0');
    expect(index.entries.some((e: { type: string }) => e.type === 'doc')).toBe(true);
    expect(index.entries.some((e: { type: string }) => e.type === 'api')).toBe(true);
    expect(
      index.entries.every(
        (e: { id: string; title: string; href: string }) => e.id && e.title && e.href
      )
    ).toBe(true);
  });
});
