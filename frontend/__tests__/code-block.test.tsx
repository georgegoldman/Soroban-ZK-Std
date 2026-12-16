import React from 'react';
import { act, fireEvent, render, screen, waitFor } from '@testing-library/react';
import '@testing-library/jest-dom';
import { CodeBlock } from '@/components/CodeBlock';

jest.mock('next-themes', () => ({
  useTheme: () => ({ resolvedTheme: 'dark' }),
}));

jest.mock('shiki', () => ({
  createHighlighter: jest.fn().mockResolvedValue({
    codeToHtml: (code: string) => `<pre><code>${code}</code></pre>`,
  }),
}));

describe('CodeBlock copy accessibility', () => {
  const writeTextMock = jest.fn();

  beforeEach(() => {
    jest.useFakeTimers();
    writeTextMock.mockReset();
    writeTextMock.mockResolvedValue(undefined);
    Object.defineProperty(navigator, 'clipboard', {
      value: { writeText: writeTextMock },
      configurable: true,
    });
  });

  afterEach(() => {
    jest.useRealTimers();
  });

  it('renders a copy button with an aria-label and an empty polite aria-live region', async () => {
    await act(async () => {
      render(<CodeBlock code="let x = 42;" language="rust" />);
    });

    const button = screen.getByRole('button', { name: 'Copy code' });
    expect(button).toBeInTheDocument();

    const liveRegion = screen.getByRole('status');
    expect(liveRegion).toHaveAttribute('aria-live', 'polite');
    expect(liveRegion).toHaveTextContent('');
  });

  it('announces "Copied" in the aria-live region when clicked and resets after timeout', async () => {
    await act(async () => {
      render(<CodeBlock code="  let x = 42;  " language="rust" />);
    });

    const button = screen.getByRole('button', { name: 'Copy code' });

    await act(async () => {
      fireEvent.click(button);
    });

    expect(writeTextMock).toHaveBeenCalledWith('let x = 42;');

    await waitFor(() => {
      expect(screen.getByRole('status')).toHaveTextContent('Copied');
    });
    expect(screen.getByRole('button', { name: 'Copied!' })).toBeInTheDocument();

    act(() => {
      jest.advanceTimersByTime(2000);
    });

    expect(screen.getByRole('status')).toHaveTextContent('');
    expect(screen.getByRole('button', { name: 'Copy code' })).toBeInTheDocument();
  });
});
