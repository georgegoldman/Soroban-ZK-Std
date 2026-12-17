#!/usr/bin/env node
/**
 * generate-api-docs.mjs
 *
 * Ingests Rust source files from the monorepo and emits lib/api-data.json.
 * Parses public items (fn, struct, enum, trait, type, const) and their
 * associated triple-slash doc comments.
 *
 * Usage:
 *   node scripts/generate-api-docs.mjs
 *
 * Run automatically via the `prebuild` npm script defined in package.json.
 * Output: frontend/lib/api-data.json
 */

import { readFileSync, writeFileSync, readdirSync, statSync } from "fs";
import { resolve, dirname, join, extname, relative, sep } from "path";
import { fileURLToPath, pathToFileURL } from "url";

const __filename = fileURLToPath(import.meta.url);
const __dirname = dirname(__filename);

const REPO_ROOT = resolve(__dirname, "../../");
const OUT_FILE = resolve(__dirname, "../lib/api-data.json");

const CRATES = [
  {
    name: "soroban-zk-core",
    srcPath: join(REPO_ROOT, "crates/soroban-zk-core/src"),
    description:
      "Pure cryptographic math. No Soroban dependencies. Compiles to no_std.",
  },
  {
    name: "soroban-zk-std",
    srcPath: join(REPO_ROOT, "crates/soroban-zk-std/src"),
    description:
      "Stellar integration. Traits that extend the Soroban Env, host-function mappings, and XDR conversion.",
  },
];

function walkDir(dir) {
  const files = [];
  for (const entry of readdirSync(dir)) {
    const full = join(dir, entry);
    const stat = statSync(full);
    if (stat.isDirectory()) {
      files.push(...walkDir(full));
    } else if (extname(entry) === ".rs") {
      files.push(full);
    }
  }
  return files;
}

/**
 * Convert a source file path into a Rust module path relative to the crate src.
 * Examples:
 *   src/lib.rs                 -> "root"
 *   src/stark.rs               -> "stark"
 *   src/stark/fri.rs           -> "stark::fri"
 *   src/gadgets/hash/mod.rs    -> "gadgets::hash"
 */
export function moduleFromFilePath(filePath, srcPath) {
  const rel = relative(srcPath, filePath).split(sep).join("/");
  const withoutExt = rel.replace(/\.rs$/, "");
  const parts = withoutExt.split("/");
  const last = parts[parts.length - 1];
  if (last === "mod") {
    parts.pop();
  } else if (last === "lib") {
    parts.pop();
  }
  return parts.length > 0 ? parts.join("::") : "root";
}

/**
 * Scan upward from an item and collect all `///` doc lines.
 * Attributes (`#[...]`) between the item and its docs are skipped.
 */
export function collectDocLines(lines, itemLineIndex) {
  const docs = [];
  for (let i = itemLineIndex - 1; i >= 0; i--) {
    const t = lines[i].trim();
    if (t.startsWith("///")) {
      docs.unshift(t.replace(/^\/\/\/\s?/, ""));
    } else if (t.startsWith("#[")) {
      // Skip attributes such as #[inline], #[contracttype], #[cfg(...)].
      continue;
    } else if (t.startsWith("//!") || t === "") {
      break;
    } else {
      break;
    }
  }
  return docs.join(" ").trim();
}

export function extractSignature(lines, startIndex) {
  let sig = "";
  for (let i = startIndex; i < Math.min(startIndex + 10, lines.length); i++) {
    const line = lines[i];
    sig += (i === startIndex ? "" : " ") + line.trim();
    const braceIdx = sig.indexOf("{");
    if (braceIdx !== -1) {
      sig = sig.substring(0, braceIdx).trim();
      break;
    }
    if (line.trim().endsWith(";")) break;
  }
  return sig.replace(/\s+/g, " ").trim();
}

const ITEM_RE =
  /^pub\s+(?:async\s+)?(fn|struct|enum|trait|type|const)\s+(\w+)/;

export function parseFileContent(content, crateName, module) {
  const lines = content.split("\n");
  const items = [];

  for (let i = 0; i < lines.length; i++) {
    const line = lines[i].trim();
    const m = line.match(ITEM_RE);
    if (!m) continue;

    const kind = m[1];
    const name = m[2];
    const doc = collectDocLines(lines, i);
    const signature = extractSignature(lines, i);

    items.push({
      kind,
      name,
      doc,
      signature,
      crate: crateName,
      module,
      id: `${crateName}::${module}::${name}`,
    });
  }

  return items;
}

export function parseFile(filePath, crateName, srcPath) {
  const content = readFileSync(filePath, "utf8");
  const module = moduleFromFilePath(filePath, srcPath);
  return parseFileContent(content, crateName, module);
}

export function processCrate({ name, srcPath, description }) {
  const files = walkDir(srcPath).sort();
  const items = [];

  for (const file of files) {
    items.push(...parseFile(file, name, srcPath));
  }

  // De-duplicate by full crate::module::name key so identically named items
  // in different modules are all preserved.
  const seen = new Set();
  const unique = items.filter((item) => {
    if (seen.has(item.id)) return false;
    seen.add(item.id);
    return true;
  });

  return { name, path: `crates/${name}`, description, items: unique };
}

export function main() {
  const crates = CRATES.map(processCrate);
  const totalItems = crates.reduce((s, c) => s + c.items.length, 0);

  const output = {
    generated_at: new Date().toISOString(),
    version: "1.0.0",
    crates,
  };

  writeFileSync(OUT_FILE, JSON.stringify(output, null, 2), "utf8");
  console.log(`api-data.json written to ${OUT_FILE}`);
  console.log(`Extracted ${totalItems} public items from ${CRATES.length} crates`);
}

const invokedPath = process.argv[1] ? pathToFileURL(resolve(process.argv[1])).href : "";
if (import.meta.url === invokedPath) {
  main();
}
