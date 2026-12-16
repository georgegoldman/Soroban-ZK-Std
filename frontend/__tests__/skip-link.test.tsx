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

import RootLayout from '@/app/layout';
import Home from '@/app/page';

const FOCUSABLE_SELECTOR =
  'a[href], area[href], input:not([disabled]), select:not([disabled]), ' +
  'textarea:not([disabled]), button:not([disabled]), iframe, object, embed, ' +
  '[tabindex]:not([tabindex="-1"]), [contenteditable]';

describe('skip-to-content link', () => {
  it('is the first focusable element and targets the main landmark', () => {
    const markup = renderToStaticMarkup(
      <RootLayout>
        <Home />
      </RootLayout>
    );
    const document = new DOMParser().parseFromString(markup, 'text/html');

    const skipLink = document.querySelector('a[href="#main-content"]');
    expect(skipLink).not.toBeNull();
    expect(skipLink?.textContent?.trim()).toBe('Skip to content');

    const focusable = document.querySelectorAll(FOCUSABLE_SELECTOR);
    expect(focusable[0]).toBe(skipLink);

    const main = document.getElementById('main-content');
    expect(main).not.toBeNull();
    expect(main?.tagName).toBe('MAIN');
  });

  it('adds the main-content id to the home page main landmark', () => {
    render(<Home />);
    expect(screen.getByRole('main')).toHaveAttribute('id', 'main-content');
  });
});
