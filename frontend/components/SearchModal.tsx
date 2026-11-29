'use client';

import React, { useState, useEffect, useRef, useMemo } from 'react';
import Link from 'next/link';
import { useFocusTrap } from '../hooks/useFocusTrap';
import { getFlatNavItems } from '../lib/navigation';
import searchIndexData from '../lib/search-index.json';

interface SearchIndexEntry {
  id: string;
  type: 'doc' | 'api';
  title: string;
  href: string;
  section: string;
  kind?: string;
  signature?: string;
  headings?: string[];
  excerpt?: string;
}

interface SearchModalProps {
  isOpen: boolean;
  onClose: () => void;
}

function escapeRegExp(value: string): string {
  return value.replace(/[.*+?^${}()|[\]\\]/g, '\\$&');
}

function fuzzyMatchInTitle(titleLower: string, term: string): boolean {
  if (term.length < 3 || term.length > titleLower.length) return false;
  let firstIdx = -1;
  let lastIdx = -1;
  let searchFrom = 0;

  for (let i = 0; i < term.length; i++) {
    const found = titleLower.indexOf(term[i], searchFrom);
    if (found === -1) return false;
    if (firstIdx === -1) firstIdx = found;
    lastIdx = found;
    searchFrom = found + 1;
  }

  return lastIdx - firstIdx + 1 <= term.length * 2;
}

function scoreEntry(entry: SearchIndexEntry, terms: string[]): number {
  const titleLower = entry.title.toLowerCase();
  const sectionLower = entry.section.toLowerCase();
  const hrefLower = entry.href.toLowerCase();
  const headingsLower = (entry.headings ?? []).join(' ').toLowerCase();
  const sigLower = (entry.signature ?? '').toLowerCase();
  const excerptLower = (entry.excerpt ?? '').toLowerCase();

  let totalScore = 0;

  for (const term of terms) {
    let termScore = 0;
    if (titleLower === term) {
      termScore = 150;
    } else if (titleLower.includes(term)) {
      termScore = 100;
    } else if (sectionLower.includes(term) || sigLower.includes(term)) {
      termScore = 60;
    } else if (headingsLower.includes(term)) {
      termScore = 45;
    } else if (hrefLower.includes(term)) {
      termScore = 35;
    } else if (excerptLower.includes(term)) {
      termScore = 20;
    } else if (fuzzyMatchInTitle(titleLower, term)) {
      termScore = 15;
    } else {
      return 0;
    }
    totalScore += termScore;
  }

  return totalScore;
}

function HighlightedText({
  text,
  terms,
}: {
  text: string;
  terms: string[];
}) {
  if (!text || terms.length === 0) return <>{text}</>;
  const pattern = terms
    .filter((t) => t.length > 0)
    .map(escapeRegExp)
    .join('|');
  if (!pattern) return <>{text}</>;

  const regex = new RegExp(`(${pattern})`, 'gi');
  const parts = text.split(regex);

  return (
    <>
      {parts.map((part, idx) =>
        idx % 2 === 1 ? (
          <mark
            key={idx}
            className="bg-amber-200/80 dark:bg-amber-500/30 text-inherit rounded px-0.5"
          >
            {part}
          </mark>
        ) : (
          <React.Fragment key={idx}>{part}</React.Fragment>
        )
      )}
    </>
  );
}

function buildUnifiedIndex(): SearchIndexEntry[] {
  const indexed = (searchIndexData.items ?? []) as SearchIndexEntry[];
  const byHref = new Map<string, SearchIndexEntry>();

  for (const item of indexed) {
    byHref.set(item.href, item);
  }

  for (const nav of getFlatNavItems()) {
    const existing = byHref.get(nav.href);
    if (existing) {
      byHref.set(nav.href, {
        ...existing,
        title: nav.title,
      });
    } else {
      byHref.set(nav.href, {
        id: `nav:${nav.href}`,
        type: 'doc',
        title: nav.title,
        href: nav.href,
        section: 'Documentation',
        headings: [],
        excerpt: '',
      });
    }
  }

  return Array.from(byHref.values());
}

export function SearchModal({ isOpen, onClose }: SearchModalProps) {
  const [query, setQuery] = useState('');
  const [activeIndex, setActiveIndex] = useState(0);
  const modalRef = useFocusTrap(isOpen);
  const inputRef = useRef<HTMLInputElement>(null);
  const resultRefs = useRef<(HTMLAnchorElement | null)[]>([]);

  const allEntries = useMemo(() => buildUnifiedIndex(), []);

  const searchTerms = useMemo(
    () =>
      query
        .trim()
        .toLowerCase()
        .split(/\s+/)
        .filter(Boolean),
    [query]
  );

  const results = useMemo(() => {
    if (searchTerms.length === 0) return [];
    const scored: { entry: SearchIndexEntry; score: number }[] = [];

    for (const entry of allEntries) {
      const score = scoreEntry(entry, searchTerms);
      if (score > 0) {
        scored.push({ entry, score });
      }
    }

    scored.sort((a, b) => b.score - a.score);
    return scored.slice(0, 20).map((s) => s.entry);
  }, [allEntries, searchTerms]);

  useEffect(() => {
    setActiveIndex(0);
  }, [query, isOpen]);

  useEffect(() => {
    if (isOpen) {
      document.body.style.overflow = 'hidden';
      setTimeout(() => inputRef.current?.focus(), 50);
    } else {
      document.body.style.overflow = '';
      setQuery('');
      setActiveIndex(0);
    }
    return () => {
      document.body.style.overflow = '';
    };
  }, [isOpen]);

  useEffect(() => {
    if (!isOpen) return;
    const handleKeyDown = (e: KeyboardEvent) => {
      if (e.key === 'Escape') {
        e.preventDefault();
        onClose();
      } else if (e.key === 'ArrowDown') {
        if (results.length > 0) {
          e.preventDefault();
          setActiveIndex((prev) => (prev + 1) % results.length);
        }
      } else if (e.key === 'ArrowUp') {
        if (results.length > 0) {
          e.preventDefault();
          setActiveIndex((prev) => (prev - 1 + results.length) % results.length);
        }
      } else if (e.key === 'Enter') {
        if (results.length > 0 && activeIndex >= 0 && activeIndex < results.length) {
          e.preventDefault();
          resultRefs.current[activeIndex]?.click();
        }
      }
    };
    document.addEventListener('keydown', handleKeyDown);
    return () => document.removeEventListener('keydown', handleKeyDown);
  }, [isOpen, onClose, results, activeIndex]);

  useEffect(() => {
    const activeEl = resultRefs.current[activeIndex];
    if (activeEl && typeof activeEl.scrollIntoView === 'function') {
      activeEl.scrollIntoView({ block: 'nearest' });
    }
  }, [activeIndex]);

  if (!isOpen) return null;

  return (
    <div className="fixed inset-0 z-[100] flex items-start justify-center pt-24 sm:pt-32">
      <div
        className="fixed inset-0 bg-neutral-900/50 backdrop-blur-sm transition-opacity"
        onClick={onClose}
        aria-hidden="true"
      />
      <div
        ref={modalRef as React.RefObject<HTMLDivElement>}
        className="relative w-full max-w-xl transform overflow-hidden rounded-xl bg-white dark:bg-neutral-900 shadow-2xl ring-1 ring-black/5 dark:ring-white/10 transition-all m-4"
        role="dialog"
        aria-modal="true"
        aria-labelledby="search-modal-title"
      >
        <div className="p-4 border-b border-neutral-100 dark:border-neutral-800 flex items-center">
          <svg
            className="w-5 h-5 text-neutral-400 dark:text-neutral-500 mr-3 shrink-0"
            fill="none"
            stroke="currentColor"
            viewBox="0 0 24 24"
            aria-hidden="true"
          >
            <path
              strokeLinecap="round"
              strokeLinejoin="round"
              strokeWidth={2}
              d="M21 21l-6-6m2-5a7 7 0 11-14 0 7 7 0 0114 0z"
            />
          </svg>
          <input
            ref={inputRef}
            type="text"
            className="w-full bg-transparent text-black dark:text-white placeholder-neutral-400 dark:placeholder-neutral-500 focus:outline-none text-lg"
            placeholder="Search documentation & Rust API..."
            value={query}
            onChange={(e) => setQuery(e.target.value)}
            aria-label="Search input"
            aria-controls="search-results-listbox"
            aria-activedescendant={
              results[activeIndex] ? `search-result-${activeIndex}` : undefined
            }
            id="search-modal-title"
          />
          <button
            type="button"
            onClick={onClose}
            className="ml-3 px-2 py-1 text-xs font-medium text-neutral-500 bg-neutral-100 dark:bg-neutral-800 hover:bg-neutral-200 dark:hover:bg-neutral-700 rounded transition-colors"
          >
            ESC
          </button>
        </div>

        <div className="max-h-[60vh] overflow-y-auto p-4">
          {!query.trim() ? (
            <div className="text-sm text-neutral-500 dark:text-neutral-400 py-8 text-center">
              Start typing to search documentation and Rust API items
            </div>
          ) : results.length > 0 ? (
            <div
              id="search-results-listbox"
              role="listbox"
              aria-label="Search results"
              className="flex flex-col space-y-1.5"
            >
              {results.map((result, idx) => {
                const isActive = idx === activeIndex;
                return (
                  <Link
                    key={result.id}
                    id={`search-result-${idx}`}
                    ref={(el) => {
                      resultRefs.current[idx] = el;
                    }}
                    href={result.href}
                    onClick={onClose}
                    onMouseEnter={() => setActiveIndex(idx)}
                    role="option"
                    aria-selected={isActive}
                    aria-label={result.title}
                    className={`px-4 py-3 rounded-lg text-sm transition-colors flex items-start justify-between gap-3 group ${
                      isActive
                        ? 'bg-neutral-100 dark:bg-neutral-800 ring-1 ring-neutral-300 dark:ring-neutral-700 text-black dark:text-white'
                        : 'bg-neutral-50 dark:bg-neutral-800/40 hover:bg-neutral-100 dark:hover:bg-neutral-800 text-neutral-900 dark:text-neutral-100'
                    }`}
                  >
                    <div className="min-w-0 flex-1">
                      <div className="flex items-center gap-2 flex-wrap">
                        <span className="font-semibold truncate">
                          <HighlightedText
                            text={result.title}
                            terms={searchTerms}
                          />
                        </span>
                        <span
                          className={`inline-flex items-center px-1.5 py-0.5 rounded text-[10px] font-mono font-semibold uppercase ${
                            result.type === 'api'
                              ? 'bg-violet-100 dark:bg-violet-900/40 text-violet-700 dark:text-violet-300'
                              : 'bg-cyan-100 dark:bg-cyan-900/40 text-cyan-700 dark:text-cyan-300'
                          }`}
                        >
                          {result.type === 'api' ? result.kind ?? 'api' : 'doc'}
                        </span>
                        <span className="text-xs text-neutral-400 dark:text-neutral-500 truncate">
                          <HighlightedText
                            text={result.section}
                            terms={searchTerms}
                          />
                        </span>
                      </div>
                      {result.excerpt && (
                        <p className="mt-1 text-xs text-neutral-500 dark:text-neutral-400 line-clamp-2">
                          <HighlightedText
                            text={result.excerpt}
                            terms={searchTerms}
                          />
                        </p>
                      )}
                    </div>
                    <svg
                      className={`w-4 h-4 mt-0.5 shrink-0 text-neutral-400 transition-opacity ${
                        isActive ? 'opacity-100' : 'opacity-0 group-hover:opacity-100'
                      }`}
                      fill="none"
                      stroke="currentColor"
                      viewBox="0 0 24 24"
                      aria-hidden="true"
                    >
                      <path
                        strokeLinecap="round"
                        strokeLinejoin="round"
                        strokeWidth={2}
                        d="M9 5l7 7-7 7"
                      />
                    </svg>
                  </Link>
                );
              })}
            </div>
          ) : (
            <div className="text-sm text-neutral-500 dark:text-neutral-400 py-8 text-center">
              No results found for &ldquo;{query}&rdquo;
            </div>
          )}
        </div>

        <div className="px-4 py-2.5 border-t border-neutral-100 dark:border-neutral-800 flex items-center justify-between text-[11px] text-neutral-400 dark:text-neutral-500">
          <div className="flex items-center gap-3">
            <span>↑↓ Navigate</span>
            <span>↵ Select</span>
            <span>ESC Close</span>
          </div>
          {query.trim() && (
            <span>
              {results.length} {results.length === 1 ? 'result' : 'results'}
            </span>
          )}
        </div>
      </div>
    </div>
  );
}
