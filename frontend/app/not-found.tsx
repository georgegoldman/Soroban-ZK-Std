"use client";

import { useMemo, useState } from "react";
import Link from "next/link";
import { usePathname } from "next/navigation";
import { getFlatNavItems, navigation } from "@/lib/navigation";

function getLastPathSegment(pathname: string | null): string {
  if (!pathname) return "";
  const segments = pathname.split("/").filter(Boolean);
  const last = segments[segments.length - 1] ?? "";
  try {
    return decodeURIComponent(last);
  } catch {
    return last;
  }
}

const topLevelSections = navigation
  .map((section) => {
    const href = section.href ?? section.children?.[0]?.href;
    if (!href) return null;
    return {
      title: section.title,
      href,
      count: section.children?.length ?? 0,
    };
  })
  .filter((section): section is { title: string; href: string; count: number } => section !== null);

const allDocs = getFlatNavItems();

export default function NotFound() {
  const pathname = usePathname();
  const initialQuery = getLastPathSegment(pathname);
  const [query, setQuery] = useState(initialQuery);

  const suggestions = useMemo(() => {
    const trimmed = query.trim().toLowerCase();
    if (!trimmed) return [];
    const terms = trimmed.split(/[\s\-_]+/).filter(Boolean);
    return allDocs.filter((item) => {
      const haystack = `${item.title} ${item.href}`.toLowerCase();
      return terms.every((term) => haystack.includes(term));
    });
  }, [query]);

  return (
    <main className="min-h-screen overflow-hidden bg-white text-black transition-colors duration-300 dark:bg-neutral-950 dark:text-white">
      <div className="relative isolate flex min-h-screen items-center px-6 py-16 sm:px-8 lg:px-12">
        <div className="absolute inset-0 -z-10 bg-[radial-gradient(circle_at_top_left,_rgba(0,0,0,0.08),_transparent_34%),radial-gradient(circle_at_bottom_right,_rgba(0,0,0,0.05),_transparent_32%)] dark:bg-[radial-gradient(circle_at_top_left,_rgba(255,255,255,0.08),_transparent_34%),radial-gradient(circle_at_bottom_right,_rgba(255,255,255,0.05),_transparent_32%)]" />

        <div className="mx-auto flex w-full max-w-6xl flex-col gap-10 lg:flex-row lg:items-start lg:gap-16">
          <section className="max-w-2xl">
            <div className="mb-6 inline-flex items-center gap-3 rounded-full border border-neutral-200 bg-white/80 px-4 py-2 text-xs font-semibold uppercase tracking-[0.28em] text-neutral-500 shadow-sm backdrop-blur dark:border-neutral-800 dark:bg-neutral-900/80 dark:text-neutral-400">
              <span className="inline-flex h-2 w-2 rounded-full bg-amber-500" />
              404 Error
            </div>

            <h1 className="text-5xl font-black tracking-tight sm:text-6xl lg:text-7xl">
              Page not found.
            </h1>

            <p className="mt-6 max-w-xl text-lg leading-8 text-neutral-600 dark:text-neutral-400 sm:text-xl">
              The route you tried does not exist, but your path back to the
              documentation is close. Search the docs below or jump straight to
              a top-level section.
            </p>

            <div className="mt-8 flex flex-wrap gap-4">
              <Link
                href="/docs"
                className="inline-flex items-center justify-center rounded-full bg-black px-6 py-3 text-sm font-semibold uppercase tracking-[0.22em] text-white transition-transform duration-200 hover:-translate-y-0.5 hover:bg-neutral-800 dark:bg-white dark:text-black dark:hover:bg-neutral-200"
              >
                Browse docs
              </Link>
              <Link
                href="/"
                className="inline-flex items-center justify-center rounded-full border border-neutral-300 bg-white px-6 py-3 text-sm font-semibold uppercase tracking-[0.22em] text-black transition-transform duration-200 hover:-translate-y-0.5 hover:border-neutral-400 hover:bg-neutral-50 dark:border-neutral-700 dark:bg-neutral-900 dark:text-white dark:hover:bg-neutral-800"
              >
                Go home
              </Link>
            </div>
          </section>

          <aside className="w-full max-w-2xl rounded-3xl border border-neutral-200 bg-white/80 p-6 shadow-[0_24px_80px_-24px_rgba(0,0,0,0.16)] backdrop-blur dark:border-neutral-800 dark:bg-neutral-900/80">
            <div className="flex items-start justify-between gap-4 border-b border-neutral-200 pb-5 dark:border-neutral-800">
              <div>
                <p className="text-xs font-semibold uppercase tracking-[0.32em] text-neutral-500 dark:text-neutral-400">
                  Find documentation
                </p>
                <h2 className="mt-2 text-2xl font-bold tracking-tight">
                  Search docs or pick a section
                </h2>
              </div>

              <div className="rounded-2xl border border-neutral-200 bg-neutral-50 px-4 py-3 text-right dark:border-neutral-800 dark:bg-neutral-950">
                <p className="text-[11px] font-semibold uppercase tracking-[0.26em] text-neutral-500 dark:text-neutral-400">
                  Detour
                </p>
                <p className="mt-1 font-mono text-sm text-neutral-700 dark:text-neutral-300">
                  {pathname || "/missing-route"}
                </p>
              </div>
            </div>

            <div className="mt-6">
              <label
                htmlFor="not-found-docs-search"
                className="block text-xs font-semibold uppercase tracking-[0.22em] text-neutral-500 dark:text-neutral-400"
              >
                Search documentation
              </label>
              <input
                id="not-found-docs-search"
                type="search"
                value={query}
                onChange={(e) => setQuery(e.target.value)}
                placeholder="Search docs by title or path..."
                aria-label="Search documentation"
                className="mt-2 w-full rounded-xl border border-neutral-300 bg-white px-4 py-3 text-sm text-black placeholder-neutral-400 focus:border-neutral-500 focus:outline-none dark:border-neutral-700 dark:bg-neutral-950 dark:text-white dark:placeholder-neutral-500 dark:focus:border-neutral-500"
              />

              {query.trim() && (
                <div className="mt-3" aria-label="Search suggestions">
                  {suggestions.length > 0 ? (
                    <ul className="max-h-48 space-y-1.5 overflow-y-auto">
                      {suggestions.map((item) => (
                        <li key={item.href}>
                          <Link
                            href={item.href}
                            className="group flex items-center justify-between rounded-xl border border-neutral-200 bg-neutral-50 px-4 py-2.5 text-sm transition-colors hover:border-neutral-300 hover:bg-white dark:border-neutral-800 dark:bg-neutral-950 dark:hover:border-neutral-700 dark:hover:bg-neutral-900"
                          >
                            <span className="font-medium text-neutral-900 dark:text-neutral-100">
                              {item.title}
                            </span>
                            <span className="font-mono text-xs text-neutral-500 dark:text-neutral-400">
                              {item.href}
                            </span>
                          </Link>
                        </li>
                      ))}
                    </ul>
                  ) : (
                    <p className="rounded-xl border border-neutral-200 bg-neutral-50 px-4 py-3 text-sm text-neutral-600 dark:border-neutral-800 dark:bg-neutral-950 dark:text-neutral-400">
                      No matching docs found for &ldquo;{query.trim()}&rdquo;.
                    </p>
                  )}
                </div>
              )}
            </div>

            <div className="mt-6 border-t border-neutral-200 pt-6 dark:border-neutral-800">
              <p className="text-xs font-semibold uppercase tracking-[0.22em] text-neutral-500 dark:text-neutral-400">
                Top-level doc sections
              </p>
              <div className="mt-3 grid gap-3 sm:grid-cols-2">
                {topLevelSections.map((section) => (
                  <Link
                    key={section.title}
                    href={section.href}
                    className="group rounded-2xl border border-neutral-200 bg-neutral-50 p-4 transition-all duration-200 hover:-translate-y-0.5 hover:border-neutral-300 hover:bg-white dark:border-neutral-800 dark:bg-neutral-950 dark:hover:border-neutral-700 dark:hover:bg-neutral-900"
                  >
                    <div className="flex items-center justify-between gap-3">
                      <h3 className="text-sm font-bold tracking-tight">
                        {section.title}
                      </h3>
                      <span className="text-base text-neutral-400 transition-transform duration-200 group-hover:translate-x-0.5 group-hover:-translate-y-0.5">
                        {"→"}
                      </span>
                    </div>
                    <p className="mt-1.5 text-xs text-neutral-600 dark:text-neutral-400">
                      {section.count} {section.count === 1 ? "guide" : "guides"}
                    </p>
                  </Link>
                ))}
              </div>
            </div>
          </aside>
        </div>
      </div>
    </main>
  );
}
