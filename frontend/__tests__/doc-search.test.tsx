import React from 'react';
import { fireEvent, render, screen } from '@testing-library/react';
import '@testing-library/jest-dom';
import { DocSearch } from '@/components/DocSearch';

describe('DocSearch (Algolia unconfigured)', () => {
  it('opens the search modal when the bar is clicked', () => {
    render(<DocSearch />);

    expect(screen.queryByRole('dialog')).not.toBeInTheDocument();
    fireEvent.click(screen.getByRole('button', { name: 'Search documentation' }));

    expect(screen.getByRole('dialog')).toBeInTheDocument();
    expect(screen.getByRole('textbox', { name: 'Search input' })).toBeInTheDocument();
  });

  it('opens the search modal with Cmd+K and Ctrl+K', () => {
    render(<DocSearch />);

    fireEvent.keyDown(document, { key: 'k', metaKey: true });
    expect(screen.getByRole('dialog')).toBeInTheDocument();
    fireEvent.keyDown(document, { key: 'Escape' });
    expect(screen.queryByRole('dialog')).not.toBeInTheDocument();

    fireEvent.keyDown(document, { key: 'K', ctrlKey: true });
    expect(screen.getByRole('dialog')).toBeInTheDocument();
  });

  it('ignores unrelated key presses', () => {
    render(<DocSearch />);
    fireEvent.keyDown(document, { key: 'a', metaKey: true });
    expect(screen.queryByRole('dialog')).not.toBeInTheDocument();
  });
});
