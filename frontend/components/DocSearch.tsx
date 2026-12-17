"use client";

import React, { useCallback, useEffect, useState } from "react";
import dynamic from "next/dynamic";
import { SearchModal } from "./SearchModal";

const appId = process.env.NEXT_PUBLIC_ALGOLIA_APP_ID ?? "";
const apiKey = process.env.NEXT_PUBLIC_ALGOLIA_SEARCH_API_KEY ?? "";
const indexName =
  process.env.NEXT_PUBLIC_ALGOLIA_INDEX_NAME ?? "soroban_zk_std";

const AlgoliaDocSearch = dynamic(
  () => import("@docsearch/react").then((mod) => mod.DocSearch),
  { ssr: false }
);

interface DocSearchProps {
  className?: string;
}

export function DocSearch({ className }: DocSearchProps) {
  const algoliaEnabled = Boolean(appId && apiKey);
  const [isOpen, setIsOpen] = useState(false);

  const close = useCallback(() => setIsOpen(false), []);

  useEffect(() => {
    if (algoliaEnabled) return;
    const handleKeyDown = (e: KeyboardEvent) => {
      if ((e.metaKey || e.ctrlKey) && e.key.toLowerCase() === "k") {
        e.preventDefault();
        setIsOpen((open) => !open);
      }
    };
    document.addEventListener("keydown", handleKeyDown);
    return () => document.removeEventListener("keydown", handleKeyDown);
  }, [algoliaEnabled]);

  if (!algoliaEnabled) {
    return (
      <>
        <button
          type="button"
          onClick={() => setIsOpen(true)}
          className={`relative w-full group flex items-center text-left pl-10 pr-16 py-2 text-sm bg-neutral-50 dark:bg-neutral-900 border border-neutral-200 dark:border-neutral-800 rounded-xl text-neutral-400 dark:text-neutral-500 hover:text-black dark:hover:text-white hover:border-neutral-300 dark:hover:border-neutral-700 focus:outline-none focus-visible:ring-2 focus-visible:ring-black dark:focus-visible:ring-white transition-all duration-200 ${className ?? ""}`}
          aria-label="Search documentation"
          aria-haspopup="dialog"
          aria-expanded={isOpen}
        >
          <svg
            className="absolute left-3 top-1/2 -translate-y-1/2 w-4 h-4 text-neutral-400 dark:text-neutral-500"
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
          <span>Search documentation...</span>
          <kbd className="absolute right-3 top-1/2 -translate-y-1/2 hidden lg:inline-flex items-center px-1.5 py-0.5 text-[10px] font-mono font-bold text-neutral-400 dark:text-neutral-500 bg-neutral-100 dark:bg-neutral-800 border border-neutral-200 dark:border-neutral-700 rounded">
            ⌘K
          </kbd>
        </button>
        <SearchModal isOpen={isOpen} onClose={close} />
      </>
    );
  }

  return (
    <div className={`docsearch-container w-full ${className ?? ""}`}>
      <AlgoliaDocSearch
        appId={appId}
        apiKey={apiKey}
        indexName={indexName}
        placeholder="Search documentation..."
        translations={{
          button: {
            buttonText: "Search documentation...",
            buttonAriaLabel: "Search documentation",
          },
        }}
      />
    </div>
  );
}
