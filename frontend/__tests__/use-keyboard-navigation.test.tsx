import { fireEvent, renderHook } from '@testing-library/react';
import { useKeyboardNavigation } from '../hooks/useKeyboardNavigation';

function createHandlers() {
  return {
    onClose: jest.fn(),
    onArrowDown: jest.fn(),
    onArrowUp: jest.fn(),
    onEnter: jest.fn(),
    onEscape: jest.fn(),
  };
}

function keyEvent(key: string) {
  const event = new KeyboardEvent('keydown', {
    key,
    bubbles: true,
    cancelable: true,
  });
  const preventDefault = jest.spyOn(event, 'preventDefault');
  return { event, preventDefault };
}

describe('useKeyboardNavigation', () => {
  it('calls the ArrowDown binding and prevents default scrolling', () => {
    const handlers = createHandlers();
    renderHook(() => useKeyboardNavigation({ isOpen: true, ...handlers }));
    const { event, preventDefault } = keyEvent('ArrowDown');

    document.dispatchEvent(event);

    expect(preventDefault).toHaveBeenCalledTimes(1);
    expect(handlers.onArrowDown).toHaveBeenCalledTimes(1);
  });

  it('calls the ArrowUp binding and prevents default scrolling', () => {
    const handlers = createHandlers();
    renderHook(() => useKeyboardNavigation({ isOpen: true, ...handlers }));
    const { event, preventDefault } = keyEvent('ArrowUp');

    document.dispatchEvent(event);

    expect(preventDefault).toHaveBeenCalledTimes(1);
    expect(handlers.onArrowUp).toHaveBeenCalledTimes(1);
  });

  it('calls the Enter binding and prevents the default action', () => {
    const handlers = createHandlers();
    renderHook(() => useKeyboardNavigation({ isOpen: true, ...handlers }));
    const { event, preventDefault } = keyEvent('Enter');

    document.dispatchEvent(event);

    expect(preventDefault).toHaveBeenCalledTimes(1);
    expect(handlers.onEnter).toHaveBeenCalledTimes(1);
  });

  it('calls the custom Escape binding when one is provided', () => {
    const handlers = createHandlers();
    renderHook(() => useKeyboardNavigation({ isOpen: true, ...handlers }));

    fireEvent.keyDown(document, { key: 'Escape' });

    expect(handlers.onEscape).toHaveBeenCalledTimes(1);
    expect(handlers.onClose).not.toHaveBeenCalled();
  });

  it('falls back to onClose for Escape when no custom binding is provided', () => {
    const handlers = createHandlers();
    renderHook(() =>
      useKeyboardNavigation({
        isOpen: true,
        onClose: handlers.onClose,
        onArrowDown: handlers.onArrowDown,
        onArrowUp: handlers.onArrowUp,
        onEnter: handlers.onEnter,
      })
    );

    fireEvent.keyDown(document, { key: 'Escape' });

    expect(handlers.onClose).toHaveBeenCalledTimes(1);
  });

  it.each(['input', 'textarea'])('ignores shortcuts inside %s elements', (tagName) => {
    const handlers = createHandlers();
    renderHook(() => useKeyboardNavigation({ isOpen: true, ...handlers }));
    const field = document.createElement(tagName);
    document.body.appendChild(field);

    fireEvent.keyDown(field, { key: 'Escape' });
    fireEvent.keyDown(field, { key: 'ArrowDown' });
    fireEvent.keyDown(field, { key: 'Enter' });

    expect(handlers.onEscape).not.toHaveBeenCalled();
    expect(handlers.onClose).not.toHaveBeenCalled();
    expect(handlers.onArrowDown).not.toHaveBeenCalled();
    expect(handlers.onEnter).not.toHaveBeenCalled();
    field.remove();
  });

  it('removes the document listener on unmount', () => {
    const handlers = createHandlers();
    const { unmount } = renderHook(() => useKeyboardNavigation({ isOpen: true, ...handlers }));

    unmount();
    fireEvent.keyDown(document, { key: 'Escape' });
    fireEvent.keyDown(document, { key: 'ArrowDown' });

    expect(handlers.onEscape).not.toHaveBeenCalled();
    expect(handlers.onClose).not.toHaveBeenCalled();
    expect(handlers.onArrowDown).not.toHaveBeenCalled();
  });

  it('does not listen while closed', () => {
    const handlers = createHandlers();
    renderHook(() => useKeyboardNavigation({ isOpen: false, ...handlers }));

    fireEvent.keyDown(document, { key: 'Escape' });
    fireEvent.keyDown(document, { key: 'ArrowDown' });

    expect(handlers.onEscape).not.toHaveBeenCalled();
    expect(handlers.onClose).not.toHaveBeenCalled();
    expect(handlers.onArrowDown).not.toHaveBeenCalled();
  });
});
