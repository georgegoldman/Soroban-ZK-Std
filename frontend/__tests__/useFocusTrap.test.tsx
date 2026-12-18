/**
 * Tests for the useFocusTrap hook.
 *
 * Coverage:
 *   - Tab from the last focusable element wraps focus to the first
 *   - Shift+Tab from the first focusable element wraps focus to the last
 *   - Focus is restored to the previously-focused element on unmount
 *   - No error or unhandled exception when the container has no focusable children
 *   - Hook is a no-op while isActive is false
 *   - First focusable element receives focus when the trap activates
 */

import React, { useRef } from 'react';
import { render, act } from '@testing-library/react';
import '@testing-library/jest-dom';
import { useFocusTrap } from '@/hooks/useFocusTrap';

// ---------------------------------------------------------------------------
// Helpers
// ---------------------------------------------------------------------------

/**
 * A minimal wrapper component that attaches the hook ref to a div and renders
 * the provided children inside it.
 */
function Trap({
  isActive,
  children,
}: {
  isActive: boolean;
  children?: React.ReactNode;
}) {
  const ref = useFocusTrap(isActive);
  return <div ref={ref}>{children}</div>;
}

/**
 * Simulate a keydown event on the document with optional modifiers.
 * jsdom does not bubble synthetic events the same way a real browser does, so
 * we dispatch a real KeyboardEvent on the element that currently holds focus.
 */
function pressTab(shiftKey = false) {
  const target = document.activeElement ?? document.body;
  const event = new KeyboardEvent('keydown', {
    key: 'Tab',
    shiftKey,
    bubbles: true,
    cancelable: true,
  });
  // Dispatch on the trap container so the hook's listener fires.
  // The hook attaches the listener to the div wrapping the children.
  const container = target.closest('div') ?? target;
  container.dispatchEvent(event);
  return event;
}

// ---------------------------------------------------------------------------
// Tab wraps from last to first
// ---------------------------------------------------------------------------

describe('useFocusTrap — Tab key wrapping', () => {
  it('wraps Tab from the last focusable element back to the first', () => {
    const { getByTestId } = render(
      <Trap isActive>
        <button data-testid="btn-first">First</button>
        <button data-testid="btn-middle">Middle</button>
        <button data-testid="btn-last">Last</button>
      </Trap>,
    );

    const first = getByTestId('btn-first');
    const last = getByTestId('btn-last');

    // The hook should focus the first element on mount.
    expect(document.activeElement).toBe(first);

    // Manually move focus to the last element, then press Tab.
    act(() => {
      last.focus();
    });
    expect(document.activeElement).toBe(last);

    act(() => {
      pressTab(false);
    });

    expect(document.activeElement).toBe(first);
  });

  it('does not preventDefault when Tab is pressed on a non-last element', () => {
    const { getByTestId } = render(
      <Trap isActive>
        <button data-testid="btn-first">First</button>
        <button data-testid="btn-last">Last</button>
      </Trap>,
    );

    // Focus the first element and press Tab — only wraps from last, so the
    // event should NOT be prevented here (browser handles normal Tab).
    act(() => {
      getByTestId('btn-first').focus();
    });

    const event = new KeyboardEvent('keydown', {
      key: 'Tab',
      shiftKey: false,
      bubbles: true,
      cancelable: true,
    });
    act(() => {
      getByTestId('btn-first').closest('div')!.dispatchEvent(event);
    });

    expect(event.defaultPrevented).toBe(false);
  });

  it('prevents default and wraps when Tab is pressed on the last element', () => {
    const { getByTestId } = render(
      <Trap isActive>
        <button data-testid="btn-first">First</button>
        <button data-testid="btn-last">Last</button>
      </Trap>,
    );

    act(() => {
      getByTestId('btn-last').focus();
    });

    const event = new KeyboardEvent('keydown', {
      key: 'Tab',
      shiftKey: false,
      bubbles: true,
      cancelable: true,
    });
    act(() => {
      getByTestId('btn-last').closest('div')!.dispatchEvent(event);
    });

    expect(event.defaultPrevented).toBe(true);
    expect(document.activeElement).toBe(getByTestId('btn-first'));
  });
});

// ---------------------------------------------------------------------------
// Shift+Tab wraps from first to last
// ---------------------------------------------------------------------------

describe('useFocusTrap — Shift+Tab key wrapping', () => {
  it('wraps Shift+Tab from the first focusable element back to the last', () => {
    const { getByTestId } = render(
      <Trap isActive>
        <button data-testid="btn-first">First</button>
        <button data-testid="btn-middle">Middle</button>
        <button data-testid="btn-last">Last</button>
      </Trap>,
    );

    const first = getByTestId('btn-first');
    const last = getByTestId('btn-last');

    // Hook auto-focuses first element on mount.
    expect(document.activeElement).toBe(first);

    // Press Shift+Tab while focus is on the first element.
    act(() => {
      pressTab(true);
    });

    expect(document.activeElement).toBe(last);
  });

  it('prevents default when Shift+Tab is pressed on the first element', () => {
    const { getByTestId } = render(
      <Trap isActive>
        <button data-testid="btn-first">First</button>
        <button data-testid="btn-last">Last</button>
      </Trap>,
    );

    act(() => {
      getByTestId('btn-first').focus();
    });

    const event = new KeyboardEvent('keydown', {
      key: 'Tab',
      shiftKey: true,
      bubbles: true,
      cancelable: true,
    });
    act(() => {
      getByTestId('btn-first').closest('div')!.dispatchEvent(event);
    });

    expect(event.defaultPrevented).toBe(true);
    expect(document.activeElement).toBe(getByTestId('btn-last'));
  });

  it('does not preventDefault when Shift+Tab is pressed on a non-first element', () => {
    const { getByTestId } = render(
      <Trap isActive>
        <button data-testid="btn-first">First</button>
        <button data-testid="btn-last">Last</button>
      </Trap>,
    );

    act(() => {
      getByTestId('btn-last').focus();
    });

    const event = new KeyboardEvent('keydown', {
      key: 'Tab',
      shiftKey: true,
      bubbles: true,
      cancelable: true,
    });
    act(() => {
      getByTestId('btn-last').closest('div')!.dispatchEvent(event);
    });

    expect(event.defaultPrevented).toBe(false);
  });
});

// ---------------------------------------------------------------------------
// Focus is restored on unmount
// ---------------------------------------------------------------------------

describe('useFocusTrap — focus restoration on unmount', () => {
  it('restores focus to the previously-focused element when unmounted', () => {
    // Render an external trigger button that will hold focus before the trap.
    const { getByTestId, unmount } = render(
      <>
        <button data-testid="trigger">Open modal</button>
        <Trap isActive>
          <button data-testid="modal-btn">Inside modal</button>
        </Trap>
      </>,
    );

    const trigger = getByTestId('trigger');

    // Simulate the trigger being focused before the trap activates by
    // manually focusing it, then letting React re-render activate the trap.
    act(() => {
      trigger.focus();
    });

    // The hook auto-focuses the first element inside the trap on mount.
    expect(document.activeElement).toBe(getByTestId('modal-btn'));

    // Unmounting (closing the modal) should restore focus to the trigger.
    act(() => {
      unmount();
    });

    expect(document.activeElement).toBe(trigger);
  });

  it('does not throw when unmounted with no previously focused element', () => {
    const { unmount } = render(
      <Trap isActive>
        <button>Inside</button>
      </Trap>,
    );
    // body is the active element when nothing else is focused; unmount must not throw.
    expect(() => {
      act(() => {
        unmount();
      });
    }).not.toThrow();
  });

  it('restores focus when isActive switches from true to false', () => {
    function ControlledTrap({ active }: { active: boolean }) {
      return (
        <Trap isActive={active}>
          <button data-testid="inner">Inner</button>
        </Trap>
      );
    }

    const { getByTestId, rerender } = render(
      <>
        <button data-testid="outside">Outside</button>
        <ControlledTrap active={false} />
      </>,
    );

    act(() => {
      getByTestId('outside').focus();
    });

    // Activate the trap.
    rerender(
      <>
        <button data-testid="outside">Outside</button>
        <ControlledTrap active />
      </>,
    );
    expect(document.activeElement).toBe(getByTestId('inner'));

    // Deactivate — focus should return to the outside button.
    rerender(
      <>
        <button data-testid="outside">Outside</button>
        <ControlledTrap active={false} />
      </>,
    );
    expect(document.activeElement).toBe(getByTestId('outside'));
  });
});

// ---------------------------------------------------------------------------
// No focusable children
// ---------------------------------------------------------------------------

describe('useFocusTrap — no focusable children', () => {
  it('does not throw when the container has no focusable children', () => {
    expect(() => {
      render(
        <Trap isActive>
          <p>No interactive elements here</p>
          <span>Just text</span>
        </Trap>,
      );
    }).not.toThrow();
  });

  it('does not move focus away from the previously focused element when there are no focusable children', () => {
    const { getByTestId } = render(
      <>
        <button data-testid="outside">Outside</button>
        <Trap isActive>
          <p>No buttons here</p>
        </Trap>
      </>,
    );

    act(() => {
      getByTestId('outside').focus();
    });

    // Re-render to trigger the effect with isActive=true but no focusable children.
    // Focus should remain on the outside button since the hook returns early.
    expect(document.activeElement).toBe(getByTestId('outside'));
  });

  it('does not attach a keydown listener when there are no focusable children', () => {
    const addEventSpy = jest.spyOn(HTMLDivElement.prototype, 'addEventListener');

    render(
      <Trap isActive>
        <p>No buttons</p>
      </Trap>,
    );

    // The hook returns early before attaching a listener when firstElement is absent.
    expect(addEventSpy).not.toHaveBeenCalledWith('keydown', expect.any(Function));
    addEventSpy.mockRestore();
  });
});

// ---------------------------------------------------------------------------
// Hook is inactive when isActive is false
// ---------------------------------------------------------------------------

describe('useFocusTrap — inactive state', () => {
  it('does not focus any child element when isActive is false', () => {
    const { getByTestId } = render(
      <>
        <button data-testid="outside">Outside</button>
        <Trap isActive={false}>
          <button data-testid="inside">Inside</button>
        </Trap>
      </>,
    );

    act(() => {
      getByTestId('outside').focus();
    });

    expect(document.activeElement).toBe(getByTestId('outside'));
    expect(document.activeElement).not.toBe(getByTestId('inside'));
  });

  it('does not attach a keydown listener when isActive is false', () => {
    const addEventSpy = jest.spyOn(HTMLDivElement.prototype, 'addEventListener');

    render(
      <Trap isActive={false}>
        <button>Inside</button>
      </Trap>,
    );

    expect(addEventSpy).not.toHaveBeenCalledWith('keydown', expect.any(Function));
    addEventSpy.mockRestore();
  });

  it('removes the keydown listener when isActive switches from true to false', () => {
    const removeEventSpy = jest.spyOn(HTMLDivElement.prototype, 'removeEventListener');

    const { rerender } = render(
      <Trap isActive>
        <button>Inside</button>
      </Trap>,
    );

    rerender(
      <Trap isActive={false}>
        <button>Inside</button>
      </Trap>,
    );

    expect(removeEventSpy).toHaveBeenCalledWith('keydown', expect.any(Function));
    removeEventSpy.mockRestore();
  });
});

// ---------------------------------------------------------------------------
// First element receives focus on activation
// ---------------------------------------------------------------------------

describe('useFocusTrap — initial focus', () => {
  it('focuses the first focusable element when the trap activates', () => {
    const { getByTestId } = render(
      <Trap isActive>
        <button data-testid="first">First</button>
        <button data-testid="second">Second</button>
      </Trap>,
    );

    expect(document.activeElement).toBe(getByTestId('first'));
  });

  it('focuses the first element among mixed focusable types', () => {
    const { getByTestId } = render(
      <Trap isActive>
        <input data-testid="input" type="text" />
        <button data-testid="button">Button</button>
        <a data-testid="link" href="#">
          Link
        </a>
      </Trap>,
    );

    // The input comes first in DOM order.
    expect(document.activeElement).toBe(getByTestId('input'));
  });

  it('ignores non-Tab keydown events', () => {
    const { getByTestId } = render(
      <Trap isActive>
        <button data-testid="first">First</button>
        <button data-testid="last">Last</button>
      </Trap>,
    );

    act(() => {
      getByTestId('last').focus();
    });

    const event = new KeyboardEvent('keydown', {
      key: 'Enter',
      bubbles: true,
      cancelable: true,
    });
    act(() => {
      getByTestId('last').closest('div')!.dispatchEvent(event);
    });

    // Focus must not change on non-Tab keys.
    expect(document.activeElement).toBe(getByTestId('last'));
    expect(event.defaultPrevented).toBe(false);
  });
});
