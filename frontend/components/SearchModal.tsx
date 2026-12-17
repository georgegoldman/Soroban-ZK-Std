'use client';

import React, { useState, useEffect, useRef, useMemo, useCallback } from 'react';
import Link from 'next/link';
import { useFocusTrap } from '../hooks/useFocusTrap';
import { getFlatNavItems } from '../lib/navigation';
import rawSearchIndex from '../lib/search-index.json';
import {
  searchEntries,
  splitHighlight,
  type SearchIndexEntry,
} from '../lib/search';

interface SearchModalProps {
  isOpen: boolean;
  onClose: () => void;
}

interface IndexFile {
  entries: SearchIndexEntry[];
}

function Highlight({ text, query }: { text: string; query: string }) {
  const parts = splitHighlight(text, query);
  return (
    <>
      {parts.map((part, index) =>
        part.match ? (
          <mark
            key={index}
            className="bg-yellow-200 dark:bg-yellow-500/30 text-black dark:text-white rounded px-0.5"
          >
            {part.text}
          </mark>
        ) : (
          <React.Fragment key={index}>{part.text}</React.Fragment>
        )
      )}
    </>
  );
}

function getIndexEntries(): SearchIndexEntry[] {
  const file = rawSearchIndex as unknown as IndexFile;
  return Array.isArray(file.entries) ? file.entries : [];
}

export function SearchModal({ isOpen, onClose }: SearchModalProps) {
  const [query, setQuery] = useState('');
  const [activeIndex, setActiveIndex] = useState(0);
  const modalRef = useFocusTrap(isOpen);
  const inputRef = useRef<HTMLInputElement>(null);
  const resultRefs = useRef<(HTMLAnchorElement | null)[]>([]);

  const allEntries = useMemo<SearchIndexEntry[]>(() => {
    const navEntries: SearchIndexEntry[] = getFlatNavItems().map((item) => ({
      id: `nav:${item.href}`,
      type: 'nav',
      title: item.title,
      content: '',
      href: item.href,
      section: 'Documentation',
    }));
    const indexed = getIndexEntries();
    // Put nav entries first so they win ties against generated sections.
    return [...navEntries, ...indexed];
  }, []);

  const results = useMemo(() => {
    if (!query.trim()) return [];
    return searchEntries(query, allEntries);
  }, [query, allEntries]);

  useEffect(() => {
    setActiveIndex(0);
    resultRefs.current = [];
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
    return () => { document.body.style.overflow = ''; };
  }, [isOpen]);

  const openResult = useCallback(
    (index: number) => {
      const result = results[index];
      if (!result) return;
      const node = resultRefs.current[index];
      if (node) {
        // Link's onClick closes the modal.
        node.click();
      } else {
        window.location.assign(result.href);
        onClose();
      }
    },
    [results, onClose]
  );

  useEffect(() => {
    if (!isOpen) return;
    const handleKeyDown = (e: KeyboardEvent) => {
      if (e.key === 'Escape') {
        e.preventDefault();
        onClose();
        return;
      }
      if (e.key === 'ArrowDown') {
        if (results.length === 0) return;
        e.preventDefault();
        setActiveIndex((current) => (current + 1) % results.length);
      } else if (e.key === 'ArrowUp') {
        if (results.length === 0) return;
        e.preventDefault();
        setActiveIndex((current) =>
          current <= 0 ? results.length - 1 : current - 1
        );
      } else if (e.key === 'Enter') {
        if (results.length === 0) return;
        e.preventDefault();
        openResult(activeIndex);
      }
    };
    document.addEventListener('keydown', handleKeyDown);
    return () => document.removeEventListener('keydown', handleKeyDown);
  }, [isOpen, onClose, results, activeIndex, openResult]);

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
          <svg className="w-5 h-5 text-neutral-400 dark:text-neutral-500 mr-3" fill="none" stroke="currentColor" viewBox="0 0 24 24">
            <path strokeLinecap="round" strokeLinejoin="round" strokeWidth={2} d="M21 21l-6-6m2-5a7 7 0 11-14 0 7 7 0 0114 0z" />
          </svg>
          <input
            ref={inputRef}
            type="text"
            className="w-full bg-transparent text-black dark:text-white placeholder-neutral-400 dark:placeholder-neutral-500 focus:outline-none text-lg"
            placeholder="Search documentation..."
            value={query}
            onChange={(e) => setQuery(e.target.value)}
            aria-label="Search input"
            id="search-modal-title"
            autoComplete="off"
            spellCheck={false}
          />
          <button
            onClick={onClose}
            className="ml-3 px-2 py-1 text-xs font-medium text-neutral-500 bg-neutral-100 dark:bg-neutral-800 hover:bg-neutral-200 dark:hover:bg-neutral-700 rounded transition-colors"
          >
            ESC
          </button>
        </div>

        <div className="max-h-[60vh] overflow-y-auto p-4" aria-label="Search results">
          {!query ? (
            <div className="text-sm text-neutral-500 dark:text-neutral-400 py-8 text-center">
              Start typing to search documentation
            </div>
          ) : results.length > 0 ? (
            <div className="flex flex-col space-y-1">
              {results.map((result, index) => (
                <Link
                  key={result.id}
                  ref={(node) => {
                    resultRefs.current[index] = node;
                  }}
                  href={result.href}
                  onClick={onClose}
                  aria-current={index === activeIndex ? "true" : undefined}
                  data-active={index === activeIndex ? "true" : "false"}
                  onMouseEnter={() => setActiveIndex(index)}
                  className={`px-4 py-3 rounded-lg text-sm text-neutral-900 dark:text-neutral-100 transition-colors flex items-center justify-between gap-3 group ${
                    index === activeIndex
                      ? 'bg-neutral-100 dark:bg-neutral-800 ring-1 ring-neutral-300 dark:ring-neutral-700'
                      : 'bg-neutral-50 dark:bg-neutral-800/50 hover:bg-neutral-100 dark:hover:bg-neutral-800'
                  }`}
                >
                  <span className="min-w-0 flex flex-col gap-0.5">
                    <span className="font-medium flex items-center gap-2">
                      {result.type === 'api' && (
                        <span className="shrink-0 px-1.5 py-0.5 text-[10px] font-mono uppercase bg-violet-100 dark:bg-violet-500/20 text-violet-700 dark:text-violet-300 rounded">
                          {result.kind ?? 'api'}
                        </span>
                      )}
                      <Highlight text={result.title} query={query} />
                    </span>
                    {result.type !== 'nav' && result.section && (
                      <span className="text-xs text-neutral-500 dark:text-neutral-400 truncate">
                        <Highlight text={result.section} query={query} />
                      </span>
                    )}
                  </span>
                  <svg className="w-4 h-4 shrink-0 text-neutral-400 opacity-0 group-hover:opacity-100 transition-opacity" fill="none" stroke="currentColor" viewBox="0 0 24 24">
                    <path strokeLinecap="round" strokeLinejoin="round" strokeWidth={2} d="M9 5l7 7-7 7" />
                  </svg>
                </Link>
              ))}
            </div>
          ) : (
            <div className="text-sm text-neutral-500 dark:text-neutral-400 py-8 text-center">
              No results found for &ldquo;{query}&rdquo;
            </div>
          )}
        </div>

        <div className="px-4 py-2 border-t border-neutral-100 dark:border-neutral-800 flex items-center justify-end gap-3 text-[11px] text-neutral-400 dark:text-neutral-500">
          <span><kbd className="font-mono">↑</kbd><kbd className="font-mono">↓</kbd> navigate</span>
          <span><kbd className="font-mono">↵</kbd> open</span>
          <span><kbd className="font-mono">esc</kbd> close</span>
        </div>
      </div>
    </div>
  );
}
