"use client";

import { useState } from "react";

interface CopyPageButtonProps {
  markdown: string;
}

export function CopyPageButton({ markdown }: CopyPageButtonProps) {
  const [status, setStatus] = useState("");

  async function copyPage() {
    try {
      await navigator.clipboard.writeText(markdown);
      setStatus("Markdown copied.");
    } catch {
      setStatus("Copy failed. Select and copy the page content manually.");
    }
  }

  return (
    <div className="flex items-center gap-2">
      <button
        type="button"
        aria-label="Copy this page as Markdown"
        onClick={copyPage}
        className="rounded border border-neutral-300 px-3 py-1.5 font-medium text-neutral-700 hover:bg-neutral-100 focus-visible:outline focus-visible:outline-2 focus-visible:outline-offset-2 focus-visible:outline-blue-600 dark:border-neutral-700 dark:text-neutral-200 dark:hover:bg-neutral-800"
      >
        Copy as Markdown
      </button>
      <span className="sr-only" aria-live="polite">
        {status}
      </span>
    </div>
  );
}
