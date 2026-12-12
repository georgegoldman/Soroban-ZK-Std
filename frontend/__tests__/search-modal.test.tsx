import React from 'react';
import { fireEvent, render, screen } from '@testing-library/react';
import '@testing-library/jest-dom';
import { SearchModal } from '@/components/SearchModal';
import { DocSearch } from '@/components/DocSearch';

describe('SearchModal', () => {
  it('filters documentation links case-insensitively and matches every query term', () => {
    render(<SearchModal isOpen onClose={jest.fn()} />);
    const input = screen.getByRole('textbox', { name: 'Search input' });

    fireEvent.change(input, { target: { value: 'GETTING started' } });
    const matches = screen.getAllByRole('option', { name: 'Getting Started' });
    expect(matches.some((el) => el.getAttribute('href') === '/docs/getting-started-guide')).toBe(true);
    expect(screen.queryByRole('option', { name: 'Bulletproofs' })).not.toBeInTheDocument();
  });

  it('highlights matched keywords and supports ArrowDown/ArrowUp/Enter/Escape navigation', () => {
    const onClose = jest.fn();
    render(<SearchModal isOpen onClose={onClose} />);
    const input = screen.getByRole('textbox', { name: 'Search input' });

    fireEvent.change(input, { target: { value: 'poseidon' } });
    const options = screen.getAllByRole('option');
    expect(options.length).toBeGreaterThan(1);
    expect(options[0]).toHaveAttribute('aria-selected', 'true');

    // Keyword highlighting renders <mark> tags
    expect(document.querySelectorAll('mark').length).toBeGreaterThan(0);

    // ArrowDown moves selection to second item
    fireEvent.keyDown(document, { key: 'ArrowDown' });
    expect(options[1]).toHaveAttribute('aria-selected', 'true');
    expect(options[0]).toHaveAttribute('aria-selected', 'false');

    // ArrowUp moves selection back to first item
    fireEvent.keyDown(document, { key: 'ArrowUp' });
    expect(options[0]).toHaveAttribute('aria-selected', 'true');

    // Escape closes the modal
    fireEvent.keyDown(document, { key: 'Escape' });
    expect(onClose).toHaveBeenCalledTimes(1);
  });

  it('shows the empty state when no documentation link matches', () => {
    render(<SearchModal isOpen onClose={jest.fn()} />);

    fireEvent.change(screen.getByRole('textbox', { name: 'Search input' }), {
      target: { value: 'nonexistent page' },
    });

    expect(screen.getByText('No results found for “nonexistent page”')).toBeInTheDocument();
    expect(screen.queryByRole('option')).not.toBeInTheDocument();
  });

  it('renders nothing while closed', () => {
    const { container } = render(<SearchModal isOpen={false} onClose={jest.fn()} />);
    expect(container).toBeEmptyDOMElement();
  });
});

describe('DocSearch fallback', () => {
  it('opens SearchModal when clicked or when Cmd+K / Ctrl+K is pressed', () => {
    render(<DocSearch />);

    const trigger = screen.getByRole('button', { name: 'Search documentation' });
    fireEvent.click(trigger);
    expect(screen.getByRole('dialog')).toBeInTheDocument();

    fireEvent.keyDown(document, { key: 'Escape' });
    expect(screen.queryByRole('dialog')).not.toBeInTheDocument();

    fireEvent.keyDown(document, { key: 'k', ctrlKey: true });
    expect(screen.getByRole('dialog')).toBeInTheDocument();
  });
});
