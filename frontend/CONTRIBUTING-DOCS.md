# Contributing to Soroban-ZK-Std Documentation

Thank you for your interest in improving the Soroban-ZK-Std documentation! The documentation is built with Next.js and uses MDX (Markdown + JSX), which allows us to embed React components right inside standard markdown files.

This step-by-step guide will walk you through exactly how to add or update documentation.

---

## 🚀 Step 1: Run the Docs Locally

Before you make any changes, you'll want to run the site locally so you can preview your edits in real-time.

1. Ensure you have `Node.js` and `pnpm` installed.
2. Navigate to the frontend directory:
   ```bash
   cd frontend
   ```
3. Install dependencies:
   ```bash
   pnpm install
   ```
4. Start the development server:
   ```bash
   pnpm dev
   ```
5. Open [http://localhost:3000](http://localhost:3000) in your browser. The documentation lives under `/docs`.

---

## 📂 Step 2: Understand the Architecture

All documentation content is stored in the `frontend/content/docs/` directory.

To keep things perfectly organized, files are grouped into categorical subfolders:
* `getting-started/`: Overviews, tutorials, and onboarding.
* `core-concepts/`: Architecture, guides, and FAQs.
* `math-and-cryptography/`: ZK math, cryptographic primitives.
* `integration-and-verification/`: Verifier contract guides.
* `reference/`: Glossaries and API references.

> **Important:** The URL routing is completely flat! Even if you place a file deep in a subfolder (e.g., `content/docs/math-and-cryptography/fri.mdx`), the URL will still be a clean `/docs/fri`.

### The `.mdx` extension rule

Documentation pages must use the `.mdx` extension. Plain `.md` files are only allowed under a `specs/` directory, where algorithm specifications are kept as Markdown. This is enforced in CI by `scripts/check-doc-extensions.sh`, which walks `docs/` (skipping `specs/`) and fails on any forbidden `.md` file.

Before opening a PR, run the same check from the repository root:

```bash
bash scripts/check-doc-extensions.sh
```

Expected output when the tree is clean:

```text
OK: all documentation files use .mdx
```

Renaming a page to `.mdx` also requires updating any internal links that pointed at the old `.md` file.

---

## ✍️ Step 3: Create or Edit a File

To add a new page:
1. Pick the correct subfolder in `frontend/content/docs/`.
2. Create a new `.mdx` file (e.g., `my-new-guide.mdx`).
3. Add the frontmatter block described below as the very first lines of the file.
4. Write your content.

### Frontmatter fields

Every documentation page starts with a YAML frontmatter block: the first line must be `---`, followed by the fields and a closing `---` line. The block must be closed. `stripFrontmatter()` in `frontend/lib/mdx.ts` only removes a block that starts at the beginning of the file and has a closing delimiter; an unclosed block is rendered as part of the page.

#### Fields read by `lib/mdx.ts`

`lib/mdx.ts` does not read any key inside the YAML block. `stripFrontmatter()` discards the whole block before rendering, and the metadata returned by `getAllDocSlugs()` is derived from the filename instead:

| Value | Type | Required? | Source |
| :--- | :--- | :--- | :--- |
| `slug` | `string` | Yes, always generated | Filename without `.mdx`/`.md` (for example, `my-new-guide.mdx` → `my-new-guide`). It controls the `/docs/<slug>` route. |
| `filePath` | `string` | Yes, always generated | Path to the discovered file on disk; used to read the source for rendering. |

Do not add `slug:` or `filePath:` keys to frontmatter — they are ignored. Keep the root-level heading in the body (for example, `# My New Guide`) because it is what readers see as the page title.

#### Frontmatter keys checked by CI and policy

| Field | Type | Required? | Where it is checked |
| :--- | :--- | :--- | :--- |
| `title` | Quoted YAML string | **Required** | `.github/workflows/docs-checker.yml` fails when `title:` is absent. |
| `description` | Quoted YAML string | **Required** | `.github/workflows/docs-checker.yml` fails when `description:` is absent. Keep it to one sentence; it is intended for search results and link previews. |
| `protocol` | String (for example, `"25"`) | Optional; strongly recommended | `.github/workflows/docs-checker.yml` warns when it is missing. State the Stellar protocol version the page targets. |
| `cap` | String (for example, `"CAP-0075"`) | Optional; strongly recommended for ZK docs | `.github/workflows/docs-checker.yml` warns for ZK-related pages (filenames containing `cap0075`, `zk`, `bn254` or `poseidon`) when neither `cap:` nor a `CAP-00` reference is present. |

Quote scalar values, put each field on its own line, and keep the block at the top of the file: the checker looks for the opening `---` within the first five lines. If a page does not target a CAP, omit `cap` rather than leaving an empty value.

#### Copy-paste template

```mdx
---
title: "My New Guide"
description: "One-sentence summary shown in search results and link previews"
protocol: "25"
cap: "CAP-0075"
---

# My New Guide

Start writing here.
```

Remove the `cap` line when no CAP applies to the page. Keep `title` and `description` even on short pages.

### Using Special Components
Because we use MDX, you have access to powerful custom formatting tools:

**Code Blocks:**
Standard markdown code blocks are automatically intercepted by our Shiki engine for syntax highlighting and line numbers.
\`\`\`rust
pub fn verify() -> bool {
    true
}
\`\`\`

**Math Equations:**
Wrap mathematical equations in `$$` (for blocks) or `$` (for inline). Be sure to keep `$$` block formulas entirely on one single line to prevent parsing errors.
\`\`\`text
$$ \sum_{i=0}^n x_i $$
\`\`\`

**Callouts / Alerts:**
You can use our custom Alert component for warnings or tips.
\`\`\`tsx
<Alert variant="info" title="Note">
  This is an important piece of information.
</Alert>
\`\`\`

---

## 🧭 Step 4: Add the Page to the Sidebar

Just creating an `.mdx` file doesn't automatically put it on the website's sidebar navigation.

To make your page visible to users:
1. Open `frontend/lib/navigation.ts`.
2. Find the relevant categorical section.
3. Add a new entry to the `children` array. The `href` MUST match your file's name (without the `.mdx` extension).

For example, if your file is named `my-new-guide.mdx`:
```ts
{
  title: "Getting Started",
  children: [
    { title: "Introduction", href: "/docs" },
    { title: "My New Guide", href: "/docs/my-new-guide" }, // <-- Add this!
  ],
}
```

---

## ✅ Step 5: Test and Submit

1. **Test your changes:** Verify your new page loads perfectly at `http://localhost:3000/docs/my-new-guide`. Check the sidebar, make sure links aren't broken, and ensure your markdown renders without errors.
2. **Check the extension rule:** From the repository root, run `bash scripts/check-doc-extensions.sh` (see Step 2).
3. **Check the frontend:** Run `pnpm --dir frontend test` and `pnpm --dir frontend build`. The docs checker in CI additionally verifies that each `.mdx` page has `title` and `description` frontmatter and no non-`.mdx` files slipped into the docs tree.
4. **Commit:** Commit your changes.
5. **Pull Request:** Open a PR against the main repository! Your new documentation will be automatically compiled and statically generated on the next production build.
