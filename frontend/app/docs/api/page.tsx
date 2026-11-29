"use client";

import React, { useMemo, useState } from "react";
import { DocsLayout } from "@/components/DocsLayout";
import apiData from "@/lib/api-data.json";

interface ApiItem {
  id: string;
  module: string;
  kind: string;
  name: string;
  doc: string;
  signature: string;
}

interface ApiCrate {
  name: string;
  path: string;
  description: string;
  items: ApiItem[];
}

interface FlatApiItem extends ApiItem {
  crateName: string;
  cratePath: string;
}

const ITEM_KINDS = ["all", "fn", "struct", "enum", "trait", "type", "const"] as const;

const KIND_STYLES: Record<string, string> = {
  fn: "bg-blue-100 text-blue-800 dark:bg-blue-900/40 dark:text-blue-300",
  struct: "bg-emerald-100 text-emerald-800 dark:bg-emerald-900/40 dark:text-emerald-300",
  enum: "bg-amber-100 text-amber-800 dark:bg-amber-900/40 dark:text-amber-300",
  trait: "bg-violet-100 text-violet-800 dark:bg-violet-900/40 dark:text-violet-300",
  type: "bg-cyan-100 text-cyan-800 dark:bg-cyan-900/40 dark:text-cyan-300",
  const: "bg-rose-100 text-rose-800 dark:bg-rose-900/40 dark:text-rose-300",
};

export default function ApiDocsPage() {
  const crates = (apiData.crates ?? []) as ApiCrate[];

  const [selectedCrate, setSelectedCrate] = useState<string>("all");
  const [selectedModule, setSelectedModule] = useState<string>("all");
  const [selectedKind, setSelectedKind] = useState<string>("all");
  const [searchQuery, setSearchQuery] = useState<string>("");

  const allItems = useMemo<FlatApiItem[]>(() => {
    const flat: FlatApiItem[] = [];
    for (const crate of crates) {
      for (const item of crate.items) {
        flat.push({
          ...item,
          crateName: crate.name,
          cratePath: crate.path,
        });
      }
    }
    return flat;
  }, [crates]);

  const availableModules = useMemo(() => {
    const modules = new Set<string>();
    for (const item of allItems) {
      if (selectedCrate === "all" || item.crateName === selectedCrate) {
        modules.add(item.module);
      }
    }
    return Array.from(modules).sort();
  }, [allItems, selectedCrate]);

  const filteredItems = useMemo(() => {
    const terms = searchQuery
      .trim()
      .toLowerCase()
      .split(/\s+/)
      .filter(Boolean);

    return allItems.filter((item) => {
      if (selectedCrate !== "all" && item.crateName !== selectedCrate) {
        return false;
      }
      if (selectedModule !== "all" && item.module !== selectedModule) {
        return false;
      }
      if (selectedKind !== "all" && item.kind !== selectedKind) {
        return false;
      }
      if (terms.length > 0) {
        const haystack =
          `${item.id} ${item.name} ${item.module} ${item.signature} ${item.doc}`.toLowerCase();
        return terms.every((term) => haystack.includes(term));
      }
      return true;
    });
  }, [allItems, selectedCrate, selectedModule, selectedKind, searchQuery]);

  const handleCrateChange = (crateName: string) => {
    setSelectedCrate(crateName);
    setSelectedModule("all");
  };

  return (
    <DocsLayout>
      <div className="mb-8">
        <h1 className="text-4xl md:text-5xl font-extrabold text-black dark:text-white tracking-tight mb-4">
          Rust API Reference
        </h1>
        <p className="text-lg text-neutral-500 dark:text-neutral-400 leading-relaxed max-w-3xl">
          Filterable public API documentation extracted from{" "}
          <code className="px-1.5 py-0.5 bg-neutral-100 dark:bg-neutral-800 rounded text-sm font-mono text-black dark:text-white">
            soroban-zk-core
          </code>{" "}
          and{" "}
          <code className="px-1.5 py-0.5 bg-neutral-100 dark:bg-neutral-800 rounded text-sm font-mono text-black dark:text-white">
            soroban-zk-std
          </code>
          .
        </p>
      </div>

      {/* Crate overview cards */}
      <div className="grid grid-cols-1 md:grid-cols-2 gap-4 mb-8">
        {crates.map((crate) => {
          const isSelected = selectedCrate === crate.name;
          return (
            <button
              key={crate.name}
              type="button"
              onClick={() =>
                handleCrateChange(isSelected ? "all" : crate.name)
              }
              className={`text-left p-5 rounded-xl border transition-all ${
                isSelected
                  ? "border-black dark:border-white bg-neutral-100 dark:bg-neutral-900"
                  : "border-neutral-200 dark:border-neutral-800 bg-neutral-50 dark:bg-neutral-900/50 hover:border-neutral-300 dark:hover:border-neutral-700"
              }`}
            >
              <div className="flex items-center justify-between gap-2 mb-2">
                <span className="font-bold font-mono text-black dark:text-white">
                  {crate.name}
                </span>
                <span className="text-xs font-mono px-2 py-0.5 rounded bg-neutral-200/70 dark:bg-neutral-800 text-neutral-600 dark:text-neutral-400">
                  {crate.items.length} items
                </span>
              </div>
              <p className="text-sm text-neutral-500 dark:text-neutral-400">
                {crate.description}
              </p>
            </button>
          );
        })}
      </div>

      {/* Filters */}
      <div className="p-4 rounded-xl border border-neutral-200 dark:border-neutral-800 bg-neutral-50/70 dark:bg-neutral-900/40 mb-8 space-y-4">
        <div className="grid grid-cols-1 sm:grid-cols-2 lg:grid-cols-3 gap-3">
          <div>
            <label
              htmlFor="api-search-input"
              className="block text-xs font-semibold uppercase tracking-wider text-neutral-500 dark:text-neutral-400 mb-1.5"
            >
              Filter API
            </label>
            <input
              id="api-search-input"
              type="text"
              value={searchQuery}
              onChange={(e) => setSearchQuery(e.target.value)}
              placeholder="Search name, signature, or doc..."
              className="w-full px-3 py-2 text-sm rounded-lg bg-white dark:bg-neutral-950 border border-neutral-200 dark:border-neutral-800 text-black dark:text-white placeholder-neutral-400 focus:outline-none focus:ring-2 focus:ring-black dark:focus:ring-white"
            />
          </div>

          <div>
            <label
              htmlFor="api-crate-select"
              className="block text-xs font-semibold uppercase tracking-wider text-neutral-500 dark:text-neutral-400 mb-1.5"
            >
              Crate
            </label>
            <select
              id="api-crate-select"
              value={selectedCrate}
              onChange={(e) => handleCrateChange(e.target.value)}
              className="w-full px-3 py-2 text-sm rounded-lg bg-white dark:bg-neutral-950 border border-neutral-200 dark:border-neutral-800 text-black dark:text-white focus:outline-none focus:ring-2 focus:ring-black dark:focus:ring-white"
            >
              <option value="all">All crates ({allItems.length})</option>
              {crates.map((crate) => (
                <option key={crate.name} value={crate.name}>
                  {crate.name} ({crate.items.length})
                </option>
              ))}
            </select>
          </div>

          <div>
            <label
              htmlFor="api-module-select"
              className="block text-xs font-semibold uppercase tracking-wider text-neutral-500 dark:text-neutral-400 mb-1.5"
            >
              Module
            </label>
            <select
              id="api-module-select"
              value={selectedModule}
              onChange={(e) => setSelectedModule(e.target.value)}
              className="w-full px-3 py-2 text-sm rounded-lg bg-white dark:bg-neutral-950 border border-neutral-200 dark:border-neutral-800 text-black dark:text-white focus:outline-none focus:ring-2 focus:ring-black dark:focus:ring-white"
            >
              <option value="all">
                All modules ({availableModules.length})
              </option>
              {availableModules.map((mod) => (
                <option key={mod} value={mod}>
                  {mod}
                </option>
              ))}
            </select>
          </div>
        </div>

        <div className="flex flex-wrap items-center justify-between gap-3 pt-2 border-t border-neutral-200/70 dark:border-neutral-800">
          <div className="flex flex-wrap items-center gap-1.5" role="group" aria-label="Filter by item kind">
            {ITEM_KINDS.map((kind) => {
              const active = selectedKind === kind;
              return (
                <button
                  key={kind}
                  type="button"
                  onClick={() => setSelectedKind(kind)}
                  className={`px-2.5 py-1 rounded-md text-xs font-mono font-semibold transition-colors ${
                    active
                      ? "bg-black text-white dark:bg-white dark:text-black"
                      : "bg-white dark:bg-neutral-900 text-neutral-600 dark:text-neutral-400 border border-neutral-200 dark:border-neutral-800 hover:border-neutral-300 dark:hover:border-neutral-700"
                  }`}
                >
                  {kind}
                </button>
              );
            })}
          </div>

          <span className="text-xs text-neutral-500 dark:text-neutral-400 font-mono">
            Showing {filteredItems.length} of {allItems.length} items
          </span>
        </div>
      </div>

      {/* API Cards */}
      {filteredItems.length === 0 ? (
        <div className="p-10 rounded-xl border border-dashed border-neutral-300 dark:border-neutral-700 text-center">
          <p className="text-neutral-500 dark:text-neutral-400 text-sm">
            No API items match the current filters.
          </p>
        </div>
      ) : (
        <div className="space-y-4">
          {filteredItems.map((item) => (
            <article
              key={item.id}
              id={item.id}
              className="scroll-mt-24 p-5 rounded-xl border border-neutral-200 dark:border-neutral-800 bg-white dark:bg-neutral-950 hover:border-neutral-300 dark:hover:border-neutral-700 transition-colors"
            >
              <div className="flex flex-wrap items-center gap-2 mb-2">
                <span
                  className={`inline-flex items-center px-2 py-0.5 rounded text-xs font-mono font-semibold ${
                    KIND_STYLES[item.kind] ??
                    "bg-neutral-100 text-neutral-700 dark:bg-neutral-800 dark:text-neutral-300"
                  }`}
                >
                  {item.kind}
                </span>
                <h2 className="text-base font-bold font-mono text-black dark:text-white">
                  {item.name}
                </h2>
                <span className="text-xs font-mono text-neutral-400 dark:text-neutral-500 ml-auto">
                  {item.crateName}::{item.module}
                </span>
              </div>

              <pre className="p-3 rounded-lg bg-neutral-50 dark:bg-neutral-900 border border-neutral-200/70 dark:border-neutral-800 overflow-x-auto text-xs font-mono text-neutral-800 dark:text-neutral-200 mb-3">
                <code>{item.signature}</code>
              </pre>

              {item.doc ? (
                <p className="text-sm text-neutral-600 dark:text-neutral-400 leading-relaxed">
                  {item.doc}
                </p>
              ) : (
                <p className="text-xs italic text-neutral-400 dark:text-neutral-500">
                  No rustdoc summary provided.
                </p>
              )}
            </article>
          ))}
        </div>
      )}
    </DocsLayout>
  );
}
