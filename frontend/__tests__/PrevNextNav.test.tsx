import React from 'react';
import { render, screen } from '@testing-library/react';
import '@testing-library/jest-dom';
import { PrevNextNav } from '@/components/PrevNextNav';
import { getFlatNavItems } from '@/lib/navigation';

// Mock next/navigation
jest.mock('next/navigation', () => ({
  usePathname: jest.fn(),
}));

import { usePathname } from 'next/navigation';

const mockUsePathname = usePathname as jest.Mock;

describe('PrevNextNav', () => {
  const navItems = getFlatNavItems();
  const firstPage = navItems[0];
  const lastPage = navItems[navItems.length - 1];
  const middlePage = navItems[Math.floor(navItems.length / 2)];
  const middlePageIndex = navItems.findIndex((item) => item.href === middlePage.href);

  beforeEach(() => {
    jest.clearAllMocks();
  });

  describe('first page', () => {
    it('does not render a previous link', () => {
      mockUsePathname.mockReturnValue(firstPage.href);
      render(<PrevNextNav />);

      expect(screen.queryByRole('link', { name: /previous/i })).not.toBeInTheDocument();
      expect(screen.queryByText(/←/)).not.toBeInTheDocument();
    });

    it('renders a next link to the second page', () => {
      mockUsePathname.mockReturnValue(firstPage.href);
      render(<PrevNextNav />);

      const nextLink = screen.getByRole('link', { name: /next/i });
      expect(nextLink).toHaveAttribute('href', navItems[1].href);
      expect(screen.getByText(new RegExp(navItems[1].title))).toBeInTheDocument();
      expect(screen.getByText(/→/)).toBeInTheDocument();
    });

    it('next link text matches the second page title', () => {
      mockUsePathname.mockReturnValue(firstPage.href);
      render(<PrevNextNav />);

      expect(screen.getByText(navItems[1].title)).toBeInTheDocument();
    });
  });

  describe('last page', () => {
    it('does not render a next link', () => {
      mockUsePathname.mockReturnValue(lastPage.href);
      render(<PrevNextNav />);

      expect(screen.queryByRole('link', { name: /next/i })).not.toBeInTheDocument();
      expect(screen.queryByText(/→/)).not.toBeInTheDocument();
    });

    it('renders a previous link to the second-to-last page', () => {
      mockUsePathname.mockReturnValue(lastPage.href);
      render(<PrevNextNav />);

      const prevLink = screen.getByRole('link', { name: /previous/i });
      expect(prevLink).toHaveAttribute('href', navItems[navItems.length - 2].href);
      expect(screen.getByText(new RegExp(navItems[navItems.length - 2].title))).toBeInTheDocument();
      expect(screen.getByText(/←/)).toBeInTheDocument();
    });

    it('previous link text matches the second-to-last page title', () => {
      mockUsePathname.mockReturnValue(lastPage.href);
      render(<PrevNextNav />);

      expect(screen.getByText(navItems[navItems.length - 2].title)).toBeInTheDocument();
    });
  });

  describe('middle pages', () => {
    it('renders both previous and next links', () => {
      mockUsePathname.mockReturnValue(middlePage.href);
      render(<PrevNextNav />);

      expect(screen.getByRole('link', { name: /previous/i })).toBeInTheDocument();
      expect(screen.getByRole('link', { name: /next/i })).toBeInTheDocument();
    });

    it('previous link points to the correct neighbor', () => {
      mockUsePathname.mockReturnValue(middlePage.href);
      render(<PrevNextNav />);

      const prevLink = screen.getByRole('link', { name: /previous/i });
      expect(prevLink).toHaveAttribute('href', navItems[middlePageIndex - 1].href);
      expect(screen.getByText(navItems[middlePageIndex - 1].title)).toBeInTheDocument();
    });

    it('next link points to the correct neighbor', () => {
      mockUsePathname.mockReturnValue(middlePage.href);
      render(<PrevNextNav />);

      const nextLink = screen.getByRole('link', { name: /next/i });
      expect(nextLink).toHaveAttribute('href', navItems[middlePageIndex + 1].href);
      expect(screen.getByText(navItems[middlePageIndex + 1].title)).toBeInTheDocument();
    });

    it('link text matches the neighbor page titles', () => {
      mockUsePathname.mockReturnValue(middlePage.href);
      render(<PrevNextNav />);

      expect(screen.getByText(navItems[middlePageIndex - 1].title)).toBeInTheDocument();
      expect(screen.getByText(navItems[middlePageIndex + 1].title)).toBeInTheDocument();
    });
  });

  describe('unknown path', () => {
    it('renders nothing when pathname is not in navigation', () => {
      mockUsePathname.mockReturnValue('/unknown-path');
      const { container } = render(<PrevNextNav />);

      expect(container).toBeEmptyDOMElement();
    });
  });
});
