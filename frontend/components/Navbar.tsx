"use client";

import React from "react";
import Link from "next/link";
import { VersionSelector } from "./version-selector/VersionSelector";
import { DocSearch } from "./DocSearch";

interface NavbarProps {
  onToggleSidebar: () => void;
}

export function Navbar({ onToggleSidebar }: NavbarProps) {

  return (
    <header className="sticky top-0 z-50 w-full h-16 border-b border-neutral-200 dark:border-neutral-800 bg-white/90 dark:bg-neutral-950/90 backdrop-blur-md transition-colors duration-300">
      <div className="h-full px-4 md:px-6 flex items-center justify-between">
        {/* Left: Hamburger + Logo */}
        <div className="flex items-center gap-3">
          {/* Mobile Sidebar Toggle */}
          <button
            onClick={onToggleSidebar}
            className="lg:hidden p-2 rounded-lg text-neutral-500 dark:text-neutral-400 hover:text-black dark:hover:text-white hover:bg-neutral-100 dark:hover:bg-neutral-800 transition-colors duration-150"
            aria-label="Toggle sidebar"
          >
            <svg className="w-5 h-5" fill="none" stroke="currentColor" viewBox="0 0 24 24">
              <path strokeLinecap="round" strokeLinejoin="round" strokeWidth={2} d="M4 6h16M4 12h16M4 18h16" />
            </svg>
          </button>

          {/* Logo */}
          <Link href="/" className="flex items-center gap-3 group">
            <div className="w-8 h-8 bg-black dark:bg-white rounded-lg flex items-center justify-center transition-all duration-300 group-hover:rounded-xl">
              <span className="text-white dark:text-black font-bold text-[10px] tracking-tighter">
                ZK
              </span>
            </div>
            <span className="hidden sm:block text-sm font-bold text-black dark:text-white tracking-tight">
              Soroban-ZK-Std
            </span>
            <span className="hidden sm:inline-flex items-center px-1.5 py-0.5 rounded text-[10px] font-bold bg-neutral-100 dark:bg-neutral-800 text-neutral-400 dark:text-neutral-400 border border-neutral-200 dark:border-neutral-700">
              Docs
            </span>
          </Link>
        </div>

        {/* Center: DocSearch (desktop) */}
        <div className="hidden md:flex flex-1 max-w-md mx-8">
          <DocSearch />
        </div>

        {/* Right: Actions */}
        <div className="flex items-center gap-2">
          {/* Version Selector */}
          <div className="hidden sm:block mr-2">
            <VersionSelector />
          </div>
          
          {/* GitHub Link */}
          <a
            href="https://github.com/georgegoldman/Soroban-ZK-Std"
            target="_blank"
            rel="noopener noreferrer"
            className="p-2 rounded-lg text-neutral-500 dark:text-neutral-400 hover:text-black dark:hover:text-white hover:bg-neutral-100 dark:hover:bg-neutral-800 transition-colors duration-150"
            aria-label="GitHub repository"
          >
            <svg className="w-5 h-5" fill="currentColor" viewBox="0 0 24 24">
              <path d="M12 0c-6.626 0-12 5.373-12 12 0 5.302 3.438 9.8 8.207 11.387.599.111.793-.261.793-.577v-2.234c-3.338.726-4.033-1.416-4.033-1.416-.546-1.387-1.333-1.756-1.333-1.756-1.089-.745.083-.729.083-.729 1.205.084 1.839 1.237 1.839 1.237 1.07 1.834 2.807 1.304 3.492.997.107-.775.418-1.305.762-1.604-2.665-.305-5.467-1.334-5.467-5.931 0-1.311.469-2.381 1.236-3.221-.124-.303-.535-1.524.117-3.176 0 0 1.008-.322 3.301 1.23.957-.266 1.983-.399 3.003-.404 1.02.005 2.047.138 3.006.404 2.291-1.552 3.297-1.23 3.297-1.23.653 1.653.242 2.874.118 3.176.77.84 1.235 1.911 1.235 3.221 0 4.609-2.807 5.624-5.479 5.921.43.372.823 1.102.823 2.222v3.293c0 .319.192.694.801.576 4.765-1.589 8.199-6.086 8.199-11.386 0-6.627-5.373-12-12-12z" />
            </svg>
          </a>

        </div>
      </div>

    </header>
  );
}
