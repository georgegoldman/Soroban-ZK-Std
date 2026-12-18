import React from 'react';
import { act, fireEvent, render, screen } from '@testing-library/react';
import '@testing-library/jest-dom';
import { Navbar } from '@/components/Navbar';

// Mock the child components
jest.mock('@/components/version-selector/VersionSelector', () => ({
  VersionSelector: () => (
    <select data-testid="version-selector" aria-label="Version selector">
      <option value="v1.0.0">v1.0.0</option>
      <option value="v2.0.0">v2.0.0</option>
    </select>
  ),
}));

jest.mock('@/components/SearchModal', () => ({
  SearchModal: ({ isOpen, onClose }: { isOpen: boolean; onClose: () => void }) => (
    isOpen ? (
      <div data-testid="search-modal" role="dialog" aria-modal="true">
        <button onClick={onClose} data-testid="search-modal-close">
          Close
        </button>
        <input data-testid="search-input" placeholder="Search..." />
      </div>
    ) : null
  ),
}));

describe('Navbar', () => {
  const mockOnToggleSidebar = jest.fn();

  beforeEach(() => {
    jest.clearAllMocks();
  });

  it('renders the logo link with correct href', () => {
    render(<Navbar onToggleSidebar={mockOnToggleSidebar} />);

    const logoLink = screen.getByRole('link', { name: /Soroban-ZK-Std/i });
    expect(logoLink).toHaveAttribute('href', '/');
  });

  it('renders the GitHub link with correct href', () => {
    render(<Navbar onToggleSidebar={mockOnToggleSidebar} />);

    const githubLink = screen.getByRole('link', { name: /GitHub repository/i });
    expect(githubLink).toHaveAttribute('href', 'https://github.com/georgegoldman/Soroban-ZK-Std');
    expect(githubLink).toHaveAttribute('target', '_blank');
    expect(githubLink).toHaveAttribute('rel', 'noopener noreferrer');
  });

  it('renders the version selector', () => {
    render(<Navbar onToggleSidebar={mockOnToggleSidebar} />);

    expect(screen.getByTestId('version-selector')).toBeInTheDocument();
  });

  it('renders the mobile sidebar toggle button', () => {
    render(<Navbar onToggleSidebar={mockOnToggleSidebar} />);

    const hamburgerButton = screen.getByRole('button', { name: /toggle sidebar/i });
    expect(hamburgerButton).toBeInTheDocument();
  });

  it('calls onToggleSidebar when mobile sidebar toggle is clicked', () => {
    render(<Navbar onToggleSidebar={mockOnToggleSidebar} />);

    const hamburgerButton = screen.getByRole('button', { name: /toggle sidebar/i });
    fireEvent.click(hamburgerButton);

    expect(mockOnToggleSidebar).toHaveBeenCalledTimes(1);
  });

  it('renders the search button on desktop', () => {
    render(<Navbar onToggleSidebar={mockOnToggleSidebar} />);

    const searchButton = screen.getByRole('button', { name: /search documentation/i });
    expect(searchButton).toBeInTheDocument();
    expect(searchButton).toHaveTextContent('Search documentation...');
  });

  it('opens the search modal when search button is clicked', () => {
    render(<Navbar onToggleSidebar={mockOnToggleSidebar} />);

    const searchButton = screen.getByRole('button', { name: /search documentation/i });
    fireEvent.click(searchButton);

    expect(screen.getByTestId('search-modal')).toBeInTheDocument();
  });

  it('closes the search modal when close button is clicked', () => {
    render(<Navbar onToggleSidebar={mockOnToggleSidebar} />);

    const searchButton = screen.getByRole('button', { name: /search documentation/i });
    fireEvent.click(searchButton);

    expect(screen.getByTestId('search-modal')).toBeInTheDocument();

    const closeButton = screen.getByTestId('search-modal-close');
    fireEvent.click(closeButton);

    expect(screen.queryByTestId('search-modal')).not.toBeInTheDocument();
  });

  it('renders the Docs badge', () => {
    render(<Navbar onToggleSidebar={mockOnToggleSidebar} />);

    expect(screen.getByText('Docs')).toBeInTheDocument();
  });

  it('has the correct header structure with sticky positioning', () => {
    render(<Navbar onToggleSidebar={mockOnToggleSidebar} />);

    const header = screen.getByRole('banner');
    expect(header).toHaveClass('sticky');
    expect(header).toHaveClass('top-0');
    expect(header).toHaveClass('z-50');
  });

  it('registers keyboard shortcut for search (Ctrl/Cmd + K)', () => {
    render(<Navbar onToggleSidebar={mockOnToggleSidebar} />);

    // Trigger Ctrl+K
    act(() => {
      fireEvent.keyDown(document, { key: 'k', ctrlKey: true });
    });

    expect(screen.getByTestId('search-modal')).toBeInTheDocument();

    // Close and test Meta+K (Mac)
    const closeButton = screen.getByTestId('search-modal-close');
    fireEvent.click(closeButton);

    act(() => {
      fireEvent.keyDown(document, { key: 'k', metaKey: true });
    });

    expect(screen.getByTestId('search-modal')).toBeInTheDocument();
  });

  it('prevents default behavior when search shortcut is triggered', () => {
    render(<Navbar onToggleSidebar={mockOnToggleSidebar} />);

    const preventDefault = jest.fn();
    const event = new KeyboardEvent('keydown', { key: 'k', ctrlKey: true });
    Object.defineProperty(event, 'preventDefault', { value: preventDefault });

    act(() => {
      document.dispatchEvent(event);
    });

    expect(preventDefault).toHaveBeenCalled();
  });
});