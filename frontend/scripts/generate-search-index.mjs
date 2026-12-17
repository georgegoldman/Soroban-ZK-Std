#!/usr/bin/env node
/**
 * generate-search-index.mjs
 *
 * Builds a lightweight static full-text search index over:
 *   - MDX/Markdown docs headings and excerpts (frontend/content/docs)
 *   - Rust API items from frontend/lib/api-data.json
 *
 * Output: frontend/lib/search-index.json
 *
 * Usage:
 *   node scripts/generate-search-index.mjs
 */

import { readFileSync, writeFileSync, readdirSync, statSync, existsSync } from "fs";
import { resolve, dirname, join, extname } from "path";
import { fileURLToPath, pathToFileURL } from "url";

const __filename = fileURLToPath(import.meta.url);
const __dirname = dirname(__filename);

const REPO_ROOT = resolve(__dirname, "../../");
const CONTENT_DIR = resolve(__dirname, "../content/docs");
const API_DATA_FILE = resolve(__dirname, "../lib/api-data.json");
const OUT_FILE = resolve(__dirname, "../lib/search-index.json");

const MAX_EXCERPT_LENGTH = 180;

function walkDir(dir) {
  const files = [];
  if (!existsSync(dir)) return files;
  for (const entry of readdirSync(dir).sort()) {
    const full = join(dir, entry);
    const stat = statSync(full);
    if (stat.isDirectory()) {
      files.push(...walkDir(full));
    } else {
      files.push(full);
    }
  }
  return files;
}

function stripFrontmatter(source) {
  if (!source.startsWith("---\n")) return source;
  const lines = source.split("\n");
  const endIndex = lines.findIndex((line, index) => index > 0 && line.trim() === "---");
  if (endIndex === -1) return source;
  return lines.slice(endIndex + 1).join("\n").replace(/^\n+/, "");
}

function readFrontmatterTitle(source) {
  if (!source.startsWith("---\n")) return null;
  const lines = source.split("\n");
  const endIndex = lines.findIndex((line, index) => index > 0 && line.trim() === "---");
  if (endIndex === -1) return null;
  for (let i = 1; i < endIndex; i++) {
    const m = lines[i].match(/^title:\s*["']?(.+?)["']?\s*$/);
    if (m) return m[1].trim();
  }
  return null;
}

/** GitHub-style heading slug, matching rehype-slug output for common cases. */
export function slugify(text) {
  return text
    .toLowerCase()
    .trim()
    .replace(/[^\w\s-]/g, "")
    .replace(/\s+/g, "-")
    .replace(/-+/g, "-");
}

function cleanInline(text) {
  return text
    .replace(/`([^`]*)`/g, "$1")
    .replace(/\*\*([^*]*)__?/g, "$1")
    .replace(/\*([^*]*)\*/g, "$1")
    .replace(/\[([^\]]*)\]\([^)]*\)/g, "$1")
    .replace(/<[^>]+>/g, " ")
    .replace(/&[a-z]+;/gi, " ")
    .replace(/\s+/g, " ")
    .trim();
}

function makeExcerpt(text) {
  const cleaned = cleanInline(text);
  if (cleaned.length <= MAX_EXCERPT_LENGTH) return cleaned;
  return `${cleaned.slice(0, MAX_EXCERPT_LENGTH).trim()}…`;
}

/**
 * Extract search entries from one MDX/Markdown document.
 * Emits one entry per heading section with the section excerpt.
 */
export function extractDocEntries(source, slug) {
  const titleFromFrontmatter = readFrontmatterTitle(source);
  const body = stripFrontmatter(source);
  const lines = body.split("\n");
  const entries = [];

  let pageTitle = titleFromFrontmatter;
  const sections = [];
  let current = { heading: null, level: 0, lines: [] };

  for (const line of lines) {
    // Skip fenced code blocks so `#` comments inside code are not headings.
    if (/^\s*(```|~~~)/.test(line)) {
      current.lines.push("");
      continue;
    }
    const headingMatch = line.match(/^(#{1,6})\s+(.+?)\s*#*\s*$/);
    if (headingMatch) {
      sections.push(current);
      current = {
        heading: cleanInline(headingMatch[2]),
        level: headingMatch[1].length,
        lines: [],
      };
    } else {
      current.lines.push(line);
    }
  }
  sections.push(current);

  const firstHeading = sections.find((s) => s.heading);
  if (!pageTitle) pageTitle = firstHeading ? firstHeading.heading : slug;

  const usedSlugs = new Map();
  for (const section of sections) {
    const heading = section.heading;
    const excerpt = makeExcerpt(section.lines.join(" "));

    if (!heading && !excerpt) continue;

    if (heading && section.level <= 1 && (!titleFromFrontmatter || heading === pageTitle)) {
      // Page-level entry for the top heading.
      entries.push({
        id: `doc:${slug}`,
        type: "doc",
        title: heading,
        content: excerpt,
        href: `/docs/${slug}`,
        section: pageTitle,
      });
      continue;
    }

    const headingText = heading && heading !== pageTitle ? `${pageTitle}: ${heading}` : pageTitle;
    const baseSlug = slugify(heading || pageTitle);
    const count = usedSlugs.get(baseSlug) ?? 0;
    usedSlugs.set(baseSlug, count + 1);
    const anchor = count === 0 ? baseSlug : `${baseSlug}-${count}`;

    entries.push({
      id: `doc:${slug}:${anchor}`,
      type: "doc",
      title: headingText,
      content: excerpt || headingText,
      href: heading ? `/docs/${slug}#${anchor}` : `/docs/${slug}`,
      section: pageTitle,
    });
  }

  return entries;
}

export function extractApiEntries(apiData) {
  const entries = [];
  for (const crate of apiData?.crates ?? []) {
    for (const item of crate.items ?? []) {
      const module = item.module ?? "root";
      const id = item.id ?? `${crate.name}::${module}::${item.name}`;
      const anchor = id.replace(/::/g, "-");
      entries.push({
        id: `api:${id}`,
        type: "api",
        title: item.name,
        content: [item.kind, item.signature, item.doc].filter(Boolean).join(" "),
        href: `/docs/api#${anchor}`,
        section: `${crate.name}::${module}`,
        crate: crate.name,
        module,
        kind: item.kind,
      });
    }
  }
  return entries;
}

export function buildSearchIndex() {
  const files = walkDir(CONTENT_DIR).filter((f) => {
    const isMarkdown = f.endsWith(".mdx") || f.endsWith(".md");
    const isReadme = f.split("/").pop().toLowerCase() === "readme.md";
    return isMarkdown && !isReadme;
  });

  const docEntries = [];
  for (const file of files) {
    const slug = file.split("/").pop().replace(/\.mdx?$/, "");
    const source = readFileSync(file, "utf8");
    docEntries.push(...extractDocEntries(source, slug));
  }

  let apiEntries = [];
  if (existsSync(API_DATA_FILE)) {
    try {
      apiEntries = extractApiEntries(JSON.parse(readFileSync(API_DATA_FILE, "utf8")));
    } catch {
      apiEntries = [];
    }
  }

  return {
    generated_at: new Date().toISOString(),
    version: "1.0.0",
    entries: [...docEntries, ...apiEntries],
  };
}

function main() {
  const index = buildSearchIndex();
  writeFileSync(OUT_FILE, JSON.stringify(index, null, 2), "utf8");
  const docs = index.entries.filter((e) => e.type === "doc").length;
  const api = index.entries.filter((e) => e.type === "api").length;
  console.log(`search-index.json written to ${OUT_FILE}`);
  console.log(`Indexed ${docs} doc sections and ${api} Rust API items`);
}

const invokedPath = process.argv[1] ? pathToFileURL(resolve(process.argv[1])).href : "";
if (import.meta.url === invokedPath) {
  main();
}
