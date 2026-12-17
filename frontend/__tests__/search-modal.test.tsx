import React from 'react';
import { fireEvent, render, screen } from '@testing-library/react';
import '@testing-library/jest-dom';
import { SearchModal } from '@/components/SearchModal';
import { searchEntries, splitHighlight } from '@/lib/search';

describe('SearchModal', () => {
  it('filters documentation links case-insensitively and matches every query term', () => {
    render(<SearchModal isOpen onClose={jest.fn()} />);
    const input = screen.getByRole('textbox', { name: 'Search input' });

    fireEvent.change(input, { target: { value: 'GETTING started' } });
    expect(screen.getByRole('link', { name: 'Getting Started' })).toHaveAttribute(
      'href',
      '/docs/getting-started-guide'
    );
    expect(screen.queryByRole('link', { name: 'Why Soroban' })).not.toBeInTheDocument();
  });

  it('shows the empty state when no documentation link matches', () => {
    render(<SearchModal isOpen onClose={jest.fn()} />);

    fireEvent.change(screen.getByRole('textbox', { name: 'Search input' }), {
      target: { value: 'nonexistent page' },
    });

    expect(screen.getByText('No results found for “nonexistent page”')).toBeInTheDocument();
    expect(screen.queryByRole('link')).not.toBeInTheDocument();
  });

  it('renders nothing while closed', () => {
    const { container } = render(<SearchModal isOpen={false} onClose={jest.fn()} />);
    expect(container).toBeEmptyDOMElement();
  });

  it('searches full-text index content and highlights the matched query', () => {
    const { container } = render(<SearchModal isOpen onClose={jest.fn()} />);
    const input = screen.getByRole('textbox', { name: 'Search input' });

    fireEvent.change(input, { target: { value: 'Poseidon2' } });

    expect(screen.getAllByRole('link').length).toBeGreaterThan(0);
    expect(container.querySelector('mark')).not.toBeNull();
  });

  it('supports ArrowDown/ArrowUp/Enter and Escape keyboard navigation', () => {
    const onClose = jest.fn();
    render(<SearchModal isOpen onClose={onClose} />);
    const input = screen.getByRole('textbox', { name: 'Search input' });

    fireEvent.change(input, { target: { value: 'Poseidon' } });
    const results = screen.getAllByRole('link');
    expect(results.length).toBeGreaterThan(1);
    expect(results[0]).toHaveAttribute('aria-current', 'true');

    fireEvent.keyDown(document, { key: 'ArrowDown' });
    expect(screen.getAllByRole('link')[1]).toHaveAttribute('aria-current', 'true');

    fireEvent.keyDown(document, { key: 'ArrowUp' });
    expect(screen.getAllByRole('link')[0]).toHaveAttribute('aria-current', 'true');

    // Wrap around upward to the last result.
    fireEvent.keyDown(document, { key: 'ArrowUp' });
    const allResults = screen.getAllByRole('link');
    expect(allResults[allResults.length - 1]).toHaveAttribute('aria-current', 'true');

    // Wrap around downward back to the first result.
    fireEvent.keyDown(document, { key: 'ArrowDown' });
    const first = screen.getAllByRole('link')[0] as HTMLAnchorElement;
    expect(first).toHaveAttribute('aria-current', 'true');
    const clickSpy = jest.spyOn(first, 'click');
    fireEvent.keyDown(document, { key: 'Enter' });
    expect(clickSpy).toHaveBeenCalled();
    expect(onClose).toHaveBeenCalled();

    fireEvent.keyDown(document, { key: 'Escape' });
    expect(onClose).toHaveBeenCalledTimes(2);
  });
});

describe('search helpers', () => {
  const entries = [
    {
      id: 'a',
      type: 'doc' as const,
      title: 'Poseidon Hash',
      content: 'Sponge construction over BN254.',
      href: '/docs/poseidon',
      section: 'Crypto',
    },
    {
      id: 'b',
      type: 'api' as const,
      title: 'verify_proof',
      content: 'pub fn verify_proof(env: Env) -> bool Verifies a Groth16 proof',
      href: '/docs/api#verify_proof',
      section: 'soroban-zk-std::verifier',
    },
  ];

  it('ranks title matches and requires every term', () => {
    expect(searchEntries('poseidon', entries).map((r) => r.id)).toEqual(['a']);
    expect(searchEntries('groth16 verifier', entries).map((r) => r.id)).toEqual(['b']);
    expect(searchEntries('poseidon groth16', entries)).toEqual([]);
    expect(searchEntries('   ', entries)).toEqual([]);
  });

  it('splits text for highlighting without dropping characters', () => {
    const segments = splitHighlight('Poseidon2 sponge', 'poseidon');
    expect(segments).toEqual([
      { text: 'Poseidon', match: true },
      { text: '2 sponge', match: false },
    ]);
    expect(splitHighlight('plain', '').map((s) => s.text).join('')).toBe('plain');
  });
});
