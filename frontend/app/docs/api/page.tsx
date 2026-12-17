"use client";

import React, { useMemo, useState } from "react";
import { DocsLayout } from "@/components/DocsLayout";
import apiData from "@/lib/api-data.json";

interface ApiItem {
  kind: string;
  name: string;
  doc: string;
  signature: string;
  crate?: string;
  module?: string;
  id?: string;
}

interface ApiCrate {
  name: string;
  path: string;
  description: string;
  items: ApiItem[];
}

interface ApiData {
  generated_at: string;
  version: string;
  crates: ApiCrate[];
}

interface FlatItem extends ApiItem {
  crateName: string;
  module: string;
  id: string;
}

const data = apiData as unknown as ApiData;

function anchorFor(id: string): string {
  return id.replace(/::/g, "-");
}

export default function ApiReferencePage() {
  const [query, setQuery] = useState("");
  const [crateFilter, setCrateFilter] = useState("all");
  const [moduleFilter, setModuleFilter] = useState("all");

  const allItems = useMemo<FlatItem[]>(() => {
    const items: FlatItem[] = [];
    for (const crate of data.crates ?? []) {
      for (const item of crate.items ?? []) {
        const moduleName = item.module ?? "root";
        const id = item.id ?? `${crate.name}::${moduleName}::${item.name}`;
        items.push({
          ...item,
          crateName: crate.name,
          module: moduleName,
          id,
        });
      }
    }
    return items;
  }, []);

  const modules = useMemo(() => {
    const counts = new Map<string, number>();
    for (const item of allItems) {
      if (crateFilter !== "all" && item.crateName !== crateFilter) continue;
      const key = `${item.crateName}::${item.module}`;
      counts.set(key, (counts.get(key) ?? 0) + 1);
    }
    return Array.from(counts.entries()).sort(([a], [b]) => a.localeCompare(b));
  }, [allItems, crateFilter]);

  const filtered = useMemo(() => {
    const terms = query.toLowerCase().trim().split(/\s+/).filter(Boolean);
    return allItems.filter((item) => {
      if (crateFilter !== "all" && item.crateName !== crateFilter) return false;
      if (
        moduleFilter !== "all" &&
        `${item.crateName}::${item.module}` !== moduleFilter
      ) {
        return false;
      }
      if (terms.length === 0) return true;
      const haystack = [
        item.name,
        item.kind,
        item.signature,
        item.doc,
        item.crateName,
        item.module,
      ]
        .join(" ")
        .toLowerCase();
      return terms.every((term) => haystack.includes(term));
    });
  }, [allItems, query, crateFilter, moduleFilter]);

  const handleCrateChange = (value: string) => {
    setCrateFilter(value);
    setModuleFilter("all");
  };

  return (
    <DocsLayout>
      <div className="mb-8">
        <h1 className="text-4xl md:text-5xl font-extrabold text-black dark:text-white tracking-tight mb-4">
          Rust API Reference
        </h1>
        <p className="text-lg text-neutral-500 dark:text-neutral-400 leading-relaxed max-w-3xl">
          Browse the public items exported by the Soroban-ZK-Std crates. Filter
          by crate, module, name, signature, or documentation text.
        </p>
      </div>

      <div className="mb-8 p-4 rounded-xl border border-neutral-200 dark:border-neutral-800 bg-neutral-50 dark:bg-neutral-900/50 flex flex-col gap-3">
        <input
          type="search"
          value={query}
          onChange={(e) => setQuery(e.target.value)}
          placeholder="Filter API items..."
          aria-label="Filter API items"
          className="w-full px-3 py-2 text-sm bg-white dark:bg-neutral-950 border border-neutral-200 dark:border-neutral-800 rounded-lg text-black dark:text-white placeholder-neutral-400 focus:outline-none focus-visible:ring-2 focus-visible:ring-black dark:focus-visible:ring-white"
        />
        <div className="flex flex-col sm:flex-row gap-3">
          <select
            value={crateFilter}
            onChange={(e) => handleCrateChange(e.target.value)}
            aria-label="Filter by crate"
            className="flex-1 px-3 py-2 text-sm bg-white dark:bg-neutral-950 border border-neutral-200 dark:border-neutral-800 rounded-lg text-black dark:text-white"
          >
            <option value="all">All crates</option>
            {(data.crates ?? []).map((crate) => (
              <option key={crate.name} value={crate.name}>
                {crate.name}
              </option>
            ))}
          </select>
          <select
            value={moduleFilter}
            onChange={(e) => setModuleFilter(e.target.value)}
            aria-label="Filter by module"
            className="flex-1 px-3 py-2 text-sm bg-white dark:bg-neutral-950 border border-neutral-200 dark:border-neutral-800 rounded-lg text-black dark:text-white"
          >
            <option value="all">All modules</option>
            {modules.map(([key, count]) => (
              <option key={key} value={key}>
                {key} ({count})
              </option>
            ))}
          </select>
        </div>
        <div className="text-xs text-neutral-500 dark:text-neutral-400 flex items-center justify-between">
          <span>
            Showing {filtered.length} of {allItems.length} items
          </span>
          {(query || crateFilter !== "all" || moduleFilter !== "all") && (
            <button
              type="button"
              onClick={() => {
                setQuery("");
                setCrateFilter("all");
                setModuleFilter("all");
              }}
              className="text-neutral-600 dark:text-neutral-300 hover:text-black dark:hover:text-white underline"
            >
              Clear filters
            </button>
          )}
        </div>
      </div>

      {filtered.length === 0 ? (
        <div className="text-sm text-neutral-500 dark:text-neutral-400 py-12 text-center border border-dashed border-neutral-200 dark:border-neutral-800 rounded-xl">
          No API items match the current filters.
        </div>
      ) : (
        <div className="flex flex-col gap-4">
          {filtered.map((item) => (
            <article
              key={item.id}
              id={anchorFor(item.id)}
              className="p-5 rounded-xl border border-neutral-200 dark:border-neutral-800 bg-white dark:bg-neutral-900/40 scroll-mt-24"
            >
              <div className="flex flex-wrap items-center gap-2 mb-2">
                <span className="px-2 py-0.5 text-[10px] font-mono uppercase bg-neutral-100 dark:bg-neutral-800 text-neutral-700 dark:text-neutral-300 rounded">
                  {item.kind}
                </span>
                <h2 className="text-lg font-bold font-mono text-black dark:text-white break-all">
                  {item.name}
                </h2>
              </div>
              <p className="text-xs font-mono text-neutral-500 dark:text-neutral-400 mb-3 break-all">
                {item.crateName}::{item.module}::{item.name}
              </p>
              <pre className="mb-3 p-3 rounded-lg bg-neutral-50 dark:bg-neutral-950 border border-neutral-200 dark:border-neutral-800 overflow-x-auto text-xs font-mono text-black dark:text-neutral-200">
                <code>{item.signature}</code>
              </pre>
              {item.doc ? (
                <p className="text-sm text-neutral-600 dark:text-neutral-400 leading-relaxed">
                  {item.doc}
                </p>
              ) : (
                <p className="text-sm italic text-neutral-400 dark:text-neutral-500">
                  No rustdoc comment available.
                </p>
              )}
            </article>
          ))}
        </div>
      )}
    </DocsLayout>
  );
}
