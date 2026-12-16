import fs from 'fs';
import path from 'path';
import type { MetadataRoute } from 'next';
import { getFlatNavItems } from '@/lib/navigation';
import { getDocFilePath } from '@/lib/mdx';

const SITE_URL =
  (process.env.NEXT_PUBLIC_SITE_URL ?? 'https://soroban-zk-std.dev').replace(
    /\/$/,
    ''
  );

function getFileLastModified(filePath: string | null): Date | undefined {
  if (!filePath) return undefined;
  try {
    return fs.statSync(filePath).mtime;
  } catch {
    return undefined;
  }
}

function getLastModifiedForHref(href: string): Date | undefined {
  if (href.startsWith('/docs/')) {
    const slug = href.slice('/docs/'.length);
    const docPath = getDocFilePath(slug);
    if (docPath) {
      return getFileLastModified(docPath);
    }
  }

  const appDir = path.join(process.cwd(), 'app');
  const pagePath =
    href === '/'
      ? path.join(appDir, 'page.tsx')
      : path.join(appDir, href.replace(/^\//, ''), 'page.tsx');

  return getFileLastModified(pagePath);
}

export default function sitemap(): MetadataRoute.Sitemap {
  const staticRoutes: { href: string; priority: number }[] = [
    { href: '/', priority: 1.0 },
    { href: '/tools/gas-calculator', priority: 0.7 },
  ];

  const navRoutes = getFlatNavItems().map((item) => ({
    href: item.href,
    priority: item.href === '/docs' ? 0.9 : 0.8,
  }));

  const seen = new Set<string>();
  const entries: MetadataRoute.Sitemap = [];

  for (const route of [...staticRoutes, ...navRoutes]) {
    if (seen.has(route.href)) continue;
    seen.add(route.href);

    const url = route.href === '/' ? SITE_URL : `${SITE_URL}${route.href}`;
    const lastModified = getLastModifiedForHref(route.href);

    entries.push({
      url,
      ...(lastModified ? { lastModified } : {}),
      priority: route.priority,
    });
  }

  return entries;
}
