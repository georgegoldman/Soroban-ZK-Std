import React from 'react';
import { render, screen } from '@testing-library/react';
import '@testing-library/jest-dom';

jest.mock('react-dom/server', () => {
  const { TextEncoder, TextDecoder } = require('util');
  Object.assign(globalThis, { TextEncoder, TextDecoder });
  return jest.requireActual('react-dom/server');
});

import { renderToStaticMarkup } from 'react-dom/server';

jest.mock('../app/globals.css', () => ({}), { virtual: true });
jest.mock('katex/dist/katex.min.css', () => ({}), { virtual: true });
jest.mock('next-themes', () => ({
  ThemeProvider: ({ children }: { children: React.ReactNode }) => children,
}));
jest.mock('next/navigation', () => ({
  usePathname: () => '/docs',
}));
jest.mock('next/link', () => {
  const React = require('react');
  return function MockLink({
    href,
    children,
    ...props
  }: {
    href: string;
    children: React.ReactNode;
  }) {
    return React.createElement('a', { href, ...props }, children);
  };
});
jest.mock('../components/Navbar', () => {
  const React = require('react');
  return {
    Navbar: () =>
      React.createElement(
        'header',
        null,
        React.createElement('a', { href: '/' }, 'Home')
      ),
  };
});
jest.mock('../components/Sidebar', () => {
  const React = require('react');
  return {
    Sidebar: () =>
      React.createElement(
        'aside',
        { 'aria-label': 'Sidebar Navigation' },
        React.createElement(
          'nav',
          null,
          React.createElement('a', { href: '/docs' }, 'Docs')
        )
      ),
  };
});
jest.mock('../components/PrevNextNav', () => ({ PrevNextNav: () => null }));
jest.mock('../components/TocSidebar', () => ({ TocSidebar: () => null }));

import RootLayout from '@/app/layout';
import Home from '@/app/page';
import NotFound from '@/app/not-found';
import { DocsLayout } from '@/components/DocsLayout';

const FOCUSABLE_SELECTOR =
  'a[href], area[href], input:not([disabled]), select:not([disabled]), ' +
  'textarea:not([disabled]), button:not([disabled]), iframe, object, embed, ' +
  '[tabindex]:not([tabindex="-1"]), [contenteditable]';

function parseLayout(node: React.ReactNode) {
  const markup = renderToStaticMarkup(<RootLayout>{node}</RootLayout>);
  return new DOMParser().parseFromString(markup, 'text/html');
}

describe('skip-to-content link', () => {
  it('is the first focusable element on the home page', () => {
    const parsed = parseLayout(<Home />);

    const skipLink = parsed.querySelector('a[href="#main-content"]');
    expect(skipLink).not.toBeNull();
    expect(skipLink?.textContent?.trim()).toBe('Skip to content');

    const focusable = parsed.querySelectorAll(FOCUSABLE_SELECTOR);
    expect(focusable[0]).toBe(skipLink);

    const main = parsed.getElementById('main-content');
    expect(main).not.toBeNull();
    expect(main?.tagName).toBe('MAIN');
    expect(main?.getAttribute('tabindex')).toBe('-1');
  });

  it('does not wrap the home page navigation or footer inside main', () => {
    const { container } = render(<Home />);
    const main = screen.getByRole('main');

    expect(main).toHaveAttribute('id', 'main-content');
    expect(main).toHaveAttribute('tabindex', '-1');
    expect(main.querySelector('header')).toBeNull();
    expect(main.querySelector('nav')).toBeNull();
    expect(main.querySelector('footer')).toBeNull();
    expect(container.querySelector('header')).not.toBeNull();
    expect(container.querySelector('footer')).not.toBeNull();
  });

  it('adds the main-content target to the docs layout, outside its navigation', () => {
    const parsed = parseLayout(
      <DocsLayout>
        <div>Docs content</div>
      </DocsLayout>
    );

    expect(parsed.querySelectorAll('a[href="#main-content"]')[0]).toBe(
      parsed.querySelectorAll(FOCUSABLE_SELECTOR)[0]
    );

    const main = parsed.getElementById('main-content');
    expect(main).not.toBeNull();
    expect(main?.tagName).toBe('MAIN');
    expect(main?.getAttribute('tabindex')).toBe('-1');
    expect(main?.querySelector('header')).toBeNull();
    expect(main?.querySelector('nav')).toBeNull();
    expect(main?.querySelector('aside')).toBeNull();
    expect(parsed.querySelector('header')).not.toBeNull();
    expect(parsed.querySelector('aside')).not.toBeNull();
  });

  it('adds the main-content target to the 404 page', () => {
    const parsed = parseLayout(<NotFound />);

    expect(parsed.querySelectorAll('a[href="#main-content"]')[0]).toBe(
      parsed.querySelectorAll(FOCUSABLE_SELECTOR)[0]
    );

    const main = parsed.getElementById('main-content');
    expect(main).not.toBeNull();
    expect(main?.tagName).toBe('MAIN');
    expect(main?.getAttribute('tabindex')).toBe('-1');
  });
});
