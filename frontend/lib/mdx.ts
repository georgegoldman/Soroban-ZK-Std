import fs from 'fs';
import path from 'path';
import { spawnSync } from 'child_process';

const CONTENT_DIR = path.join(process.cwd(), 'content', 'docs');
const REPO_ROOT = path.resolve(process.cwd(), '..');

export interface MdxPageMeta {
  slug: string;
  filePath: string;
}

export function stripFrontmatter(source: string): string {
  if (!source.startsWith('---\n')) {
    return source;
  }

  const lines = source.split('\n');
  const endIndex = lines.findIndex((line, index) => index > 0 && line.trim() === '---');
  if (endIndex === -1) {
    return source;
  }

  return lines.slice(endIndex + 1).join('\n').replace(/^\n+/, '');
}

// Helper to recursively get all files in a dir
function walkDir(dir: string, fileList: string[] = []): string[] {
  if (!fs.existsSync(dir)) return fileList;
  const files = fs.readdirSync(dir);
  for (const file of files) {
    const fullPath = path.join(dir, file);
    if (fs.statSync(fullPath).isDirectory()) {
      walkDir(fullPath, fileList);
    } else {
      fileList.push(fullPath);
    }
  }
  return fileList;
}

export function getAllDocSlugs(): MdxPageMeta[] {
  const allFiles = walkDir(CONTENT_DIR);
  return allFiles
    .filter((f) => {
      const isMarkdown = f.endsWith('.mdx') || f.endsWith('.md');
      const isReadme = path.basename(f).toLowerCase() === 'readme.md';
      return isMarkdown && !isReadme;
    })
    .map((f) => {
      const fileName = path.basename(f);
      return {
        slug: fileName.replace(/\.mdx?$/, ''),
        filePath: f,
      };
    });
}

export function getDocFilePath(slug: string): string | null {
  const allDocs = getAllDocSlugs();
  const found = allDocs.find((doc) => doc.slug === slug);
  return found ? found.filePath : null;
}

export function getDocSourcePath(filePath: string): string {
  return path
    .relative(REPO_ROOT, filePath)
    .split(path.sep)
    .map(encodeURIComponent)
    .join('/');
}

export function getDocLastUpdated(filePath: string): string {
  const repoPath = path.relative(REPO_ROOT, filePath);
  const gitResult = spawnSync('git', ['log', '-1', '--format=%cs', '--', repoPath], {
    cwd: REPO_ROOT,
    encoding: 'utf8',
    stdio: ['ignore', 'pipe', 'ignore'],
  });
  if (
    gitResult.error &&
    !('code' in gitResult.error && gitResult.error.code === 'ENOENT')
  ) {
    throw gitResult.error;
  }
  const gitDate = gitResult.status === 0 ? gitResult.stdout.trim() : '';
  if (gitDate) {
    return gitDate;
  }

  const source = fs.readFileSync(filePath, 'utf8');
  const frontmatter = source.match(/^---\r?\n([\s\S]*?)\r?\n---/);
  const frontmatterDate = frontmatter?.[1].match(/^lastUpdated:\s*["']?(\d{4}-\d{2}-\d{2})["']?\s*$/m)?.[1];
  if (frontmatterDate && !Number.isNaN(Date.parse(`${frontmatterDate}T00:00:00Z`))) {
    return frontmatterDate;
  }

  return fs.statSync(filePath).mtime.toISOString().slice(0, 10);
}
