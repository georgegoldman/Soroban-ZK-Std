import { notFound } from 'next/navigation';
import fs from 'fs';
import { MDXRemote } from 'next-mdx-remote/rsc';
import remarkGfm from 'remark-gfm';
import remarkMath from 'remark-math';
import rehypeKatex from 'rehype-katex';
import rehypeSlug from 'rehype-slug';
import { DocsLayout } from '@/components/DocsLayout';
import { CopyPageButton } from '@/components/CopyPageButton';
import { Alert } from '@/components/mdx/Alert';
import { Callout } from '@/components/mdx/Callout';
import { Demo } from '@/components/mdx/Demo';
import { MdxCodeBlock } from '@/components/mdx/MdxCodeBlock';
import { getAllDocSlugs, getDocFilePath, getDocLastUpdated, getDocSourcePath } from '@/lib/mdx';

function stripFrontmatter(source: string): string {
  if (!source.startsWith('---\n')) {
    return source;
  }

  const lines = source.split('\n');
  let endIndex = -1;

  for (let i = 1; i < lines.length; i += 1) {
    if (lines[i].trim() === '---') {
      endIndex = i;
      break;
    }
  }

  if (endIndex === -1) {
    return source;
  }

  return lines.slice(endIndex + 1).join('\n').replace(/^\n+/, '');
}

export async function generateStaticParams() {
  return getAllDocSlugs().map(({ slug }) => ({ slug }));
}

const mdxComponents = {
  Alert,
  Callout,
  Demo,
  h1: ({ children }: { children?: React.ReactNode }) => (
    <h1 className="text-4xl font-extrabold text-black dark:text-white tracking-tight mb-6 pb-2 border-b border-neutral-200 dark:border-neutral-800">
      {children}
    </h1>
  ),
  h2: ({ id, children }: { id?: string; children?: React.ReactNode }) => (
    <h2 id={id} className="text-2xl font-bold text-black dark:text-white tracking-tight mt-10 mb-4 scroll-mt-24">
      {children}
    </h2>
  ),
  h3: ({ id, children }: { id?: string; children?: React.ReactNode }) => (
    <h3 id={id} className="text-xl font-semibold text-black dark:text-white mt-8 mb-3 scroll-mt-24">
      {children}
    </h3>
  ),
  h4: ({ id, children }: { id?: string; children?: React.ReactNode }) => (
    <h4 id={id} className="text-lg font-semibold text-black dark:text-white mt-6 mb-2 scroll-mt-24">
      {children}
    </h4>
  ),
  p: ({ children }: { children?: React.ReactNode }) => (
    <p className="text-neutral-600 dark:text-neutral-400 leading-relaxed mb-4">
      {children}
    </p>
  ),
  ul: ({ children }: { children?: React.ReactNode }) => (
    <ul className="list-disc list-inside space-y-2 mb-4 text-neutral-600 dark:text-neutral-400 ml-4">
      {children}
    </ul>
  ),
  ol: ({ children }: { children?: React.ReactNode }) => (
    <ol className="list-decimal list-inside space-y-2 mb-4 text-neutral-600 dark:text-neutral-400 ml-4">
      {children}
    </ol>
  ),
  li: ({ children }: { children?: React.ReactNode }) => (
    <li className="leading-relaxed">{children}</li>
  ),
  a: ({ href, children }: { href?: string; children?: React.ReactNode }) => (
    <a
      href={href}
      className="text-blue-600 dark:text-blue-400 hover:underline underline-offset-2"
    >
      {children}
    </a>
  ),
  code: ({ children, className }: { children?: React.ReactNode; className?: string }) => {
    const isBlock = className?.startsWith('language-');
    if (isBlock) {
      return <MdxCodeBlock className={className}>{children}</MdxCodeBlock>;
    }
    return (
      <code className="bg-neutral-100 dark:bg-neutral-800 text-black dark:text-white px-1.5 py-0.5 rounded text-sm font-mono">
        {children}
      </code>
    );
  },
  pre: ({ children }: { children?: React.ReactNode }) => <>{children}</>,
  blockquote: ({ children }: { children?: React.ReactNode }) => (
    <blockquote className="border-l-4 border-neutral-300 dark:border-neutral-700 pl-4 py-1 my-4 text-neutral-500 dark:text-neutral-400 italic">
      {children}
    </blockquote>
  ),
  hr: () => <hr className="border-neutral-200 dark:border-neutral-800 my-8" />,
  table: ({ children }: { children?: React.ReactNode }) => (
    <div className="overflow-x-auto my-6">
      <table className="w-full text-sm border-collapse border border-neutral-200 dark:border-neutral-800">
        {children}
      </table>
    </div>
  ),
  th: ({ children }: { children?: React.ReactNode }) => (
    <th className="border border-neutral-200 dark:border-neutral-800 bg-neutral-50 dark:bg-neutral-900 px-4 py-2 text-left font-semibold text-black dark:text-white">
      {children}
    </th>
  ),
  td: ({ children }: { children?: React.ReactNode }) => (
    <td className="border border-neutral-200 dark:border-neutral-800 px-4 py-2 text-neutral-600 dark:text-neutral-400">
      {children}
    </td>
  ),
};

interface PageProps {
  params: { slug: string };
}

export default async function MdxDocPage({ params }: PageProps) {
  const filePath = getDocFilePath(params.slug);
  if (!filePath) notFound();

  const source = stripFrontmatter(fs.readFileSync(filePath, 'utf-8'));
  const sourcePath = getDocSourcePath(filePath);
  const lastUpdated = getDocLastUpdated(filePath);

  return (
    <DocsLayout>
      <article className="max-w-3xl min-w-0 break-words">
        <div className="mb-8 flex flex-wrap items-center justify-between gap-3 border-b border-neutral-200 pb-4 text-sm dark:border-neutral-800">
          <div className="flex flex-wrap items-center gap-x-4 gap-y-2 text-neutral-500 dark:text-neutral-400">
            <a
              href={`https://github.com/georgegoldman/Soroban-ZK-Std/edit/main/${sourcePath}`}
              target="_blank"
              rel="noopener noreferrer"
              className="font-medium text-blue-600 hover:underline dark:text-blue-400"
            >
              Edit this page on GitHub
            </a>
            <span>
              Last updated{' '}
              <time dateTime={lastUpdated}>
                {new Date(`${lastUpdated}T00:00:00Z`).toLocaleDateString('en-US', {
                  year: 'numeric',
                  month: 'long',
                  day: 'numeric',
                  timeZone: 'UTC',
                })}
              </time>
            </span>
          </div>
          <CopyPageButton markdown={fs.readFileSync(filePath, 'utf-8')} />
        </div>
        <MDXRemote
          source={source}
          components={mdxComponents}
          options={{
            mdxOptions: {
              remarkPlugins: [remarkGfm, remarkMath],
              rehypePlugins: [rehypeSlug, rehypeKatex],
              format: filePath.endsWith('.md') ? 'md' : 'mdx',
            },
          }}
        />
      </article>
    </DocsLayout>
  );
}
