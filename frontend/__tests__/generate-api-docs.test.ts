import { execFileSync } from 'child_process';
import fs from 'fs';
import path from 'path';

describe('generate-api-docs script', () => {
  it('generates documented Rust API entries keyed by crate::module::name and search-index.json', () => {
    const scriptPath = path.join(process.cwd(), 'scripts', 'generate-api-docs.mjs');
    const generatedPath = path.join(process.cwd(), 'lib', 'api-data.json');
    const searchIndexPath = path.join(process.cwd(), 'lib', 'search-index.json');
    const originalOutput = fs.existsSync(generatedPath)
      ? fs.readFileSync(generatedPath)
      : null;
    const originalSearchIndex = fs.existsSync(searchIndexPath)
      ? fs.readFileSync(searchIndexPath)
      : null;

    try {
      execFileSync(process.execPath, [scriptPath], { stdio: 'pipe' });
      const generated = JSON.parse(fs.readFileSync(generatedPath, 'utf8'));
      const searchIndex = JSON.parse(fs.readFileSync(searchIndexPath, 'utf8'));

      expect(generated.version).toBe('1.0.0');
      expect(generated.crates).toHaveLength(2);
      expect(generated.crates.map((crate: { name: string }) => crate.name)).toEqual([
        'soroban-zk-core',
        'soroban-zk-std',
      ]);

      const allItems = generated.crates.flatMap(
        (crate: {
          name: string;
          items: { id: string; module: string; kind: string; name: string; doc: string }[];
        }) => crate.items
      );

      expect(allItems.some((item: { kind: string; name: string }) => item.kind === 'fn' && item.name.length > 0)).toBe(true);

      // Every item is keyed by crate::module::name
      for (const item of allItems) {
        expect(item.id).toMatch(/^soroban-zk-(core|std)::.+::\w+$/);
        expect(item.module.length).toBeGreaterThan(0);
      }

      // Items with the same bare name in different modules are preserved
      const names = allItems.map((item: { name: string }) => item.name);
      const uniqueNames = new Set(names);
      expect(names.length).toBeGreaterThan(uniqueNames.size);

      // Items preceded by #[inline] / #[contracttype] still retain their doc comments
      expect(allItems.some((item: { doc: string }) => item.doc.length > 0)).toBe(true);

      // Search index includes both MDX docs and Rust API items
      expect(searchIndex.version).toBe('1.0.0');
      expect(Array.isArray(searchIndex.items)).toBe(true);
      expect(searchIndex.items.some((entry: { type: string }) => entry.type === 'doc')).toBe(true);
      expect(searchIndex.items.some((entry: { type: string }) => entry.type === 'api')).toBe(true);
    } finally {
      if (originalOutput) {
        fs.writeFileSync(generatedPath, originalOutput);
      } else if (fs.existsSync(generatedPath)) {
        fs.unlinkSync(generatedPath);
      }
      if (originalSearchIndex) {
        fs.writeFileSync(searchIndexPath, originalSearchIndex);
      } else if (fs.existsSync(searchIndexPath)) {
        fs.unlinkSync(searchIndexPath);
      }
    }
  });
});
