
  it('exposes an accessible modal dialog', () => {
    render(<SearchModal isOpen onClose={jest.fn()} />);

    expect(
      screen.getByRole('dialog', { name: 'Search documentation' })
    ).toHaveAttribute('aria-modal', 'true');
  });

  it('closes when Escape is pressed', () => {
    const onClose = jest.fn();

    render(<SearchModal isOpen onClose={onClose} />);

    fireEvent.keyDown(document, { key: 'Escape' });

    expect(onClose).toHaveBeenCalledTimes(1);
  });

  it('restores focus to the previously focused element when closed', () => {
    const trigger = document.createElement('button');
    trigger.textContent = 'Open search';
    document.body.appendChild(trigger);
    trigger.focus();

    const { rerender, unmount } = render(
      <SearchModal isOpen onClose={jest.fn()} />
    );

    expect(
      screen.getByRole('textbox', { name: 'Search input' })
    ).toHaveFocus();

    rerender(<SearchModal isOpen={false} onClose={jest.fn()} />);

    expect(trigger).toHaveFocus();

    unmount();
    trigger.remove();
  });