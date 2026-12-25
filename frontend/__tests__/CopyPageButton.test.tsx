import { fireEvent, render, screen } from '@testing-library/react';
import { CopyPageButton } from '@/components/CopyPageButton';

describe('CopyPageButton', () => {
  afterEach(() => {
    jest.restoreAllMocks();
  });

  it('copies the raw Markdown from its accessible button', async () => {
    const writeText = jest.fn().mockResolvedValue(undefined);
    Object.defineProperty(navigator, 'clipboard', {
      configurable: true,
      value: { writeText },
    });

    render(<CopyPageButton markdown={'---\ntitle: Test\n---\n# Test'} />);
    fireEvent.click(screen.getByRole('button', { name: 'Copy this page as Markdown' }));

    expect(writeText).toHaveBeenCalledWith('---\ntitle: Test\n---\n# Test');
    expect(await screen.findByText('Markdown copied.')).toBeTruthy();
  });

  it('announces clipboard failures', async () => {
    Object.defineProperty(navigator, 'clipboard', {
      configurable: true,
      value: { writeText: jest.fn().mockRejectedValue(new Error('denied')) },
    });

    render(<CopyPageButton markdown="# Test" />);
    fireEvent.click(screen.getByRole('button', { name: 'Copy this page as Markdown' }));

    expect(
      await screen.findByText('Copy failed. Select and copy the page content manually.'),
    ).toBeTruthy();
  });
});
