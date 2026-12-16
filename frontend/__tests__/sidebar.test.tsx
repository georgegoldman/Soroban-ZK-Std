/**
 * Tests for Sidebar active-link highlighting.
 *
 * Verifies that the sidebar marks the current page, and that the section
 * containing the active page is expanded.
 */
import React from 'react';
import { render, screen } from '@testing-library/react';
import '@testing-library/jest-dom';

// --- Module mocks (must be declared before the import under test) ---

jest.mock('next/navigation', () => ({
  usePathname: jest.fn(),
}));

jest.mock('next/link', () => {
  const MockLink = ({ href, children, className, tabIndex }: {
    href: string;
    children: React.ReactNode;
    className?: string;
    tabIndex?: number;
  }) => (
    <a href={href} className={className} tabIndex={tabIndex}>
      {children}
    </a>
  );
  MockLink.displayName = 'MockLink';
  return MockLink;
});

jest.mock('@/components/version-selector/VersionSelector', () => ({
  VersionSelector: () => <div data-testid="version-selector" />,
}));

jest.mock('@/hooks/useDocVersion', () => ({
  useDocVersion: () => ({ selectedVersion: { label: 'v1.0.0' } }),
}));

// --- Imports under test (after mocks are set up) ---

import { usePathname } from 'next/navigation';
import { Sidebar } from '@/components/Sidebar';

const mockUsePathname = usePathname as jest.MockedFunction<typeof usePathname>;

// Helper: render the sidebar with the given pathname.
function renderSidebar(pathname: string) {
  mockUsePathname.mockReturnValue(pathname);
  return render(<Sidebar open onClose={jest.fn()} />);
}

// ---------------------------------------------------------------------------
// 1. Active-link highlighting
// ---------------------------------------------------------------------------

describe('Sidebar active-link highlighting', () => {
  it('marks exactly one link as active on /docs', () => {
    renderSidebar('/docs');

    // "Introduction" links to /docs — it should be active.
    const activeLink = screen.getByRole('link', { name: 'Introduction' });
    expect(activeLink).toHaveClass('text-blue-600');

    // Every other link must not carry the active class.
    const allLinks = screen.getAllByRole('link');
    const activeLinks = allLinks.filter(
      (link) =>
        link.classList.contains('text-blue-600') ||
        link.classList.contains('dark:text-blue-400')
    );
    expect(activeLinks).toHaveLength(1);
  });

  it('marks exactly one link as active on /docs/poseidon2', () => {
    renderSidebar('/docs/poseidon2');

    const activeLink = screen.getByRole('link', { name: 'Poseidon2' });
    expect(activeLink).toHaveClass('text-blue-600');

    const activeLinks = screen
      .getAllByRole('link')
      .filter((link) => link.classList.contains('text-blue-600'));
    expect(activeLinks).toHaveLength(1);
  });

  it('marks exactly one link as active on /docs/groth16-verifier-guide', () => {
    renderSidebar('/docs/groth16-verifier-guide');

    const activeLink = screen.getByRole('link', { name: 'Groth16 Verifier' });
    expect(activeLink).toHaveClass('text-blue-600');

    const activeLinks = screen
      .getAllByRole('link')
      .filter((link) => link.classList.contains('text-blue-600'));
    expect(activeLinks).toHaveLength(1);
  });

  it('marks no nav link as active when the path does not match any entry', () => {
    renderSidebar('/docs/page-does-not-exist');

    const activeLinks = screen
      .getAllByRole('link')
      .filter((link) => link.classList.contains('text-blue-600'));
    expect(activeLinks).toHaveLength(0);
  });
});

// ---------------------------------------------------------------------------
// 2. Section expansion for the active page
// ---------------------------------------------------------------------------

describe('Sidebar section expansion', () => {
  it('expands the "Math & Cryptography" section when /docs/poseidon2 is active', () => {
    renderSidebar('/docs/poseidon2');

    // The section button for the containing group must report aria-expanded=true.
    const sectionButton = screen.getByRole('button', { name: /Math & Cryptography/i });
    expect(sectionButton).toHaveAttribute('aria-expanded', 'true');

    // The active link must be visible (tabIndex 0 means reachable by keyboard).
    const activeLink = screen.getByRole('link', { name: 'Poseidon2' });
    expect(activeLink).toHaveAttribute('tabindex', '0');
  });

  it('expands the "Integration & Verification" section for /docs/groth16-verifier-guide', () => {
    renderSidebar('/docs/groth16-verifier-guide');

    const sectionButton = screen.getByRole('button', {
      name: /Integration & Verification/i,
    });
    expect(sectionButton).toHaveAttribute('aria-expanded', 'true');

    const activeLink = screen.getByRole('link', { name: 'Groth16 Verifier' });
    expect(activeLink).toHaveAttribute('tabindex', '0');
  });

  it('expands the "Getting Started" section for /docs', () => {
    renderSidebar('/docs');

    const sectionButton = screen.getByRole('button', { name: /Getting Started/i });
    expect(sectionButton).toHaveAttribute('aria-expanded', 'true');

    const activeLink = screen.getByRole('link', { name: 'Introduction' });
    expect(activeLink).toHaveAttribute('tabindex', '0');
  });
});
