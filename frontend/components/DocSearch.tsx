"use client";

import React, { useState, useEffect } from "react";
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
  const [isModalOpen, setIsModalOpen] = useState(false);
  const useLocalSearch = !appId || !apiKey;

  useEffect(() => {
    if (!useLocalSearch) return;
    const handleKeyDown = (e: KeyboardEvent) => {
      if ((e.metaKey || e.ctrlKey) && e.key.toLowerCase() === "k") {
        e.preventDefault();
        setIsModalOpen((prev) => !prev);
      }
    };
    document.addEventListener("keydown", handleKeyDown);
    return () => document.removeEventListener("keydown", handleKeyDown);
  }, [useLocalSearch]);

  if (useLocalSearch) {
    return (
      <>
        <button
          type="button"
          onClick={() => setIsModalOpen(true)}
          className={`relative w-full group flex items-center text-left focus:outline-none focus-visible:ring-2 focus-visible:ring-black dark:focus-visible:ring-white rounded-xl ${className ?? ""}`}
          aria-label="Search documentation"
        >
          <svg
            className="absolute left-3 top-1/2 -translate-y-1/2 w-4 h-4 text-neutral-400 dark:text-neutral-500 group-hover:text-black dark:group-hover:text-white transition-colors"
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
          <span className="w-full pl-10 pr-16 py-2 text-sm bg-neutral-50 dark:bg-neutral-900 border border-neutral-200 dark:border-neutral-800 group-hover:border-neutral-300 dark:group-hover:border-neutral-700 rounded-xl text-neutral-400 dark:text-neutral-500 group-hover:text-black dark:group-hover:text-white transition-colors select-none">
            Search documentation...
          </span>
          <kbd className="absolute right-3 top-1/2 -translate-y-1/2 hidden lg:inline-flex items-center px-1.5 py-0.5 text-[10px] font-mono font-bold text-neutral-400 dark:text-neutral-500 bg-neutral-100 dark:bg-neutral-800 border border-neutral-200 dark:border-neutral-700 rounded">
            ⌘K
          </kbd>
        </button>
        <SearchModal
          isOpen={isModalOpen}
          onClose={() => setIsModalOpen(false)}
        />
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
