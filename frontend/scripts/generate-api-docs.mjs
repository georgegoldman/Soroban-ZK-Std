#!/usr/bin/env node
/**
 * generate-api-docs.mjs
 *
 * Ingests Rust source files from the monorepo and emits:
 *   - frontend/lib/api-data.json
 *   - frontend/lib/search-index.json (MDX headings/excerpts + Rust API items)
 *
 * Parses public items (fn, struct, enum, trait, type, const) and their
 * associated triple-slash doc comments (skipping #[...] attributes),
 * keying items by crate::module::name.
 *
 * Usage:
 *   node scripts/generate-api-docs.mjs
 *
 * Run automatically via the `prebuild` npm script defined in package.json.
 */

import { readFileSync, writeFileSync, readdirSync, statSync, existsSync } from "fs";
import { resolve, dirname, join, extname, relative, basename } from "path";
import { fileURLToPath } from "url";

const __filename = fileURLToPath(import.meta.url);
const __dirname = dirname(__filename);

const REPO_ROOT = resolve(__dirname, "../../");
const FRONTEND_ROOT = resolve(__dirname, "../");
const DOCS_DIR = join(FRONTEND_ROOT, "content/docs");
const OUT_FILE = resolve(__dirname, "../lib/api-data.json");
const SEARCH_INDEX_FILE = resolve(__dirname, "../lib/search-index.json");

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

function walkDir(dir, extensions) {
  if (!existsSync(dir)) return [];
  const files = [];
  for (const entry of readdirSync(dir)) {
    const full = join(dir, entry);
    const stat = statSync(full);
    if (stat.isDirectory()) {
      files.push(...walkDir(full, extensions));
    } else if (!extensions || extensions.includes(extname(entry))) {
      files.push(full);
    }
  }
  return files;
}

function hasMatchingAttrStart(lines, endIndex) {
  for (let j = endIndex - 1; j >= Math.max(0, endIndex - 15); j--) {
    const line = lines[j].trim();
    if (line.startsWith("#[")) return true;
    if (line === "" || line.startsWith("pub ") || line.endsWith(";") || line.endsWith("{") || line.endsWith("}")) {
      return false;
    }
  }
  return false;
}

export function collectDocLines(lines, itemLineIndex) {
  const docs = [];
  let inMultiLineAttr = false;

  for (let i = itemLineIndex - 1; i >= 0; i--) {
    const t = lines[i].trim();

    if (inMultiLineAttr) {
      if (t.startsWith("#[")) {
        inMultiLineAttr = false;
      }
      continue;
    }

    if (t.startsWith("///")) {
      docs.unshift(t.replace(/^\/\/\/\s?/, ""));
    } else if (t.startsWith("#[")) {
      // Skip single-line Rust attributes such as #[inline], #[contracttype], #[derive(...)]
      continue;
    } else if ((t.endsWith(")]") || t === "]") && hasMatchingAttrStart(lines, i)) {
      // Skip multi-line Rust attributes
      inMultiLineAttr = true;
      continue;
    } else {
      break;
    }
  }
  return docs.join(" ").trim();
}

function extractSignature(lines, startIndex) {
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

export function deriveModulePath(srcPath, filePath) {
  const rel = relative(srcPath, filePath).replace(/\\/g, "/");
  const withoutExt = rel.replace(/\.rs$/, "");
  if (withoutExt === "lib" || withoutExt === "main") {
    return "lib";
  }
  return withoutExt.replace(/\/mod$/, "").replace(/\//g, "::");
}

const ITEM_RE =
  /^pub\s+(?:async\s+)?(fn|struct|enum|trait|type|const)\s+(\w+)/;

function parseFile(filePath, crateName, srcPath) {
  const content = readFileSync(filePath, "utf8");
  const lines = content.split("\n");
  const modulePath = deriveModulePath(srcPath, filePath);
  const items = [];

  for (let i = 0; i < lines.length; i++) {
    const line = lines[i].trim();
    const m = line.match(ITEM_RE);
    if (!m) continue;

    const kind = m[1];
    const name = m[2];
    const doc = collectDocLines(lines, i);
    const signature = extractSignature(lines, i);
    const id = `${crateName}::${modulePath}::${name}`;

    items.push({ id, module: modulePath, kind, name, doc, signature });
  }

  return items;
}

function processCrate({ name, srcPath, description }) {
  const files = walkDir(srcPath, [".rs"]).sort();
  const items = [];

  for (const file of files) {
    items.push(...parseFile(file, name, srcPath));
  }

  // De-duplicate by fully qualified crate::module::name key
  const seen = new Set();
  const unique = items.filter((item) => {
    if (seen.has(item.id)) return false;
    seen.add(item.id);
    return true;
  });

  return { name, path: `crates/${name}`, description, items: unique };
}

function humanizeSlug(slug) {
  return slug
    .replace(/[-_]+/g, " ")
    .replace(/\b\w/g, (c) => c.toUpperCase());
}

function parseMdxDoc(filePath) {
  const raw = readFileSync(filePath, "utf8").replace(/\r\n/g, "\n");
  const slug = basename(filePath).replace(/\.mdx?$/, "");
  const relDir = relative(DOCS_DIR, dirname(filePath)).replace(/\\/g, "/");
  const section = relDir ? humanizeSlug(relDir.split("/")[0]) : "Documentation";

  let title = "";
  let body = raw;

  if (raw.startsWith("---\n")) {
    const endIdx = raw.indexOf("\n---", 4);
    if (endIdx !== -1) {
      const frontmatter = raw.slice(4, endIdx);
      const titleMatch = frontmatter.match(/^title:\s*["']?(.+?)["']?\s*$/m);
      if (titleMatch) {
        title = titleMatch[1].trim();
      }
      body = raw.slice(endIdx + 4).trim();
    }
  }

  const headings = [];
  for (const line of body.split("\n")) {
    const h1 = line.match(/^#\s+(.+)$/);
    if (h1 && !title) {
      title = h1[1].replace(/[`*_~]/g, "").trim();
      continue;
    }
    const sub = line.match(/^#{2,3}\s+(.+)$/);
    if (sub) {
      headings.push(sub[1].replace(/[`*_~]/g, "").trim());
    }
  }

  if (!title) {
    title = humanizeSlug(slug);
  }

  const plainText = body
    .replace(/```[\s\S]*?```/g, " ")
    .replace(/`[^`]*`/g, " ")
    .replace(/^#{1,6}\s+.*$/gm, " ")
    .replace(/<[^>]+>/g, " ")
    .replace(/!\[[^\]]*\]\([^)]*\)/g, " ")
    .replace(/\[([^\]]+)\]\([^)]*\)/g, "$1")
    .replace(/[*_~>#|]/g, " ")
    .replace(/\s+/g, " ")
    .trim();

  const excerpt =
    plainText.length > 280 ? `${plainText.slice(0, 277).trim()}...` : plainText;

  return {
    id: `doc:${slug}`,
    type: "doc",
    title,
    href: `/docs/${slug}`,
    section,
    headings,
    excerpt,
  };
}

function buildSearchIndex(crates) {
  const entries = [
    {
      id: "doc:introduction",
      type: "doc",
      title: "Introduction",
      href: "/docs",
      section: "Getting Started",
      headings: ["What is Soroban-ZK-Std?", "Quick Start", "Architecture", "Next Steps"],
      excerpt:
        "Soroban-ZK-Std is a high-performance, no_std cryptographic standard library for building zero-knowledge applications on the Stellar network.",
    },
    {
      id: "doc:api-reference",
      type: "doc",
      title: "API Reference",
      href: "/docs/api",
      section: "Reference",
      headings: ["soroban-zk-core", "soroban-zk-std"],
      excerpt:
        "Browse filterable Rust crate, module, signature, and rustdoc API documentation for soroban-zk-core and soroban-zk-std.",
    },
  ];

  const docFiles = walkDir(DOCS_DIR, [".md", ".mdx"])
    .filter((f) => basename(f).toLowerCase() !== "readme.md")
    .sort();

  for (const file of docFiles) {
    entries.push(parseMdxDoc(file));
  }

  for (const crate of crates) {
    for (const item of crate.items) {
      entries.push({
        id: `api:${item.id}`,
        type: "api",
        title: item.name,
        href: `/docs/api#${encodeURIComponent(item.id)}`,
        section: `${crate.name}::${item.module}`,
        kind: item.kind,
        signature: item.signature,
        headings: [],
        excerpt: item.doc || item.signature,
      });
    }
  }

  return entries;
}

function main() {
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

  const searchItems = buildSearchIndex(crates);
  const searchIndexOutput = {
    generated_at: output.generated_at,
    version: "1.0.0",
    items: searchItems,
  };

  writeFileSync(
    SEARCH_INDEX_FILE,
    JSON.stringify(searchIndexOutput, null, 2),
    "utf8"
  );
  console.log(`search-index.json written to ${SEARCH_INDEX_FILE}`);
  console.log(`Indexed ${searchItems.length} search entries`);
}

main();
