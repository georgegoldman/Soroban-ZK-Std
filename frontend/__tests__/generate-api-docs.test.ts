import { execFileSync } from 'child_process';
import fs from 'fs';
import path from 'path';
import { pathToFileURL } from 'url';

const scriptUrl = pathToFileURL(
  path.join(process.cwd(), 'scripts', 'generate-api-docs.mjs')
).href;

function runModule<T>(code: string): T {
  const output = execFileSync(process.execPath, ['--input-type=module', '-e', code], {
    encoding: 'utf8',
    env: { ...process.env, SCRIPT_URL: scriptUrl },
  });
  return JSON.parse(output) as T;
}

describe('generate-api-docs script', () => {
  it('generates documented Rust API entries for both crates', () => {
    const scriptPath = path.join(process.cwd(), 'scripts', 'generate-api-docs.mjs');
    const generatedPath = path.join(process.cwd(), 'lib', 'api-data.json');
    const originalOutput = fs.existsSync(generatedPath)
      ? fs.readFileSync(generatedPath)
      : null;

    try {
      execFileSync(process.execPath, [scriptPath], { stdio: 'pipe' });
      const generated = JSON.parse(fs.readFileSync(generatedPath, 'utf8'));

      expect(generated.version).toBe('1.0.0');
      expect(generated.crates).toHaveLength(2);
      expect(generated.crates.map((crate: { name: string }) => crate.name)).toEqual([
        'soroban-zk-core',
        'soroban-zk-std',
      ]);
      expect(
        generated.crates.some((crate: { items: { kind: string; name: string }[] }) =>
          crate.items.some((item) => item.kind === 'fn' && item.name.length > 0)
        )
      ).toBe(true);

      // Every item is keyed by crate::module::name and keys are unique.
      const ids: string[] = [];
      for (const crate of generated.crates) {
        for (const item of crate.items) {
          expect(item.id).toBe(`${crate.name}::${item.module}::${item.name}`);
          ids.push(item.id);
        }
      }
      expect(new Set(ids).size).toBe(ids.length);
    } finally {
      if (originalOutput) {
        fs.writeFileSync(generatedPath, originalOutput);
      } else if (fs.existsSync(generatedPath)) {
        fs.unlinkSync(generatedPath);
      }
    }
  });

  it('keeps doc comments separated by attributes and dedupes by crate::module::name', () => {
    const result = runModule<{
      docWithInline: string;
      docWithMultipleAttrs: string;
      id: string;
      moduleNested: string;
      rootModule: string;
      uniqueCount: number;
    }>(`
      const mod = await import(process.env.SCRIPT_URL);
      const lines = [
        '/// First line of docs.',
        '/// Second line of docs.',
        '#[inline]',
        '#[contracttype]',
        'pub fn target() -> u32 { 1 }',
        '',
        '/// Struct docs.',
        '#[derive(Clone)]',
        'pub struct Thing;',
      ];
      const withInline = mod.collectDocLines(lines, 4);
      const withAttrs = mod.collectDocLines(lines, 8);
      const src = [
        '/// Documented add.',
        '#[inline]',
        'pub fn add() {}',
        'pub fn add() {}',
        'pub fn other() {}',
      ].join('\\n');
      const items = mod.parseFileContent(src, 'my-crate', 'crypto::field');
      const result = {
        docWithInline: withInline,
        docWithMultipleAttrs: withAttrs,
        id: items[0].id,
        moduleNested: mod.moduleFromFilePath('/repo/crates/x/src/crypto/field.rs', '/repo/crates/x/src'),
        rootModule: mod.moduleFromFilePath('/repo/crates/x/src/lib.rs', '/repo/crates/x/src'),
        uniqueCount: items.filter((i) => i.id === 'my-crate::crypto::field::add').length,
      };
      console.log(JSON.stringify(result));
    `);

    expect(result.docWithInline).toBe('First line of docs. Second line of docs.');
    expect(result.docWithMultipleAttrs).toBe('Struct docs.');
    expect(result.id).toBe('my-crate::crypto::field::add');
    expect(result.moduleNested).toBe('crypto::field');
    expect(result.rootModule).toBe('root');
    // `add` appears twice in the same module, `other` once: 3 parsed, key format stable.
    expect(result.uniqueCount).toBe(2);
  });
});
