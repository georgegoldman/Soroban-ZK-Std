import { act, renderHook } from '@testing-library/react';
import { useDocVersion } from '../hooks/useDocVersion';

const storageKey = 'soroban-zk-doc-version';

describe('useDocVersion', () => {
  beforeEach(() => {
    localStorage.clear();
  });

  it('uses the latest configured version by default', () => {
    const { result } = renderHook(() => useDocVersion());

    expect(result.current.versions).toHaveLength(1);
    expect(result.current.selectedVersion).toEqual(result.current.versions[0]);
    expect(result.current.selectedVersion.isLatest).toBe(true);
  });

  it('restores a valid persisted version', () => {
    const { result } = renderHook(() => useDocVersion());
    localStorage.setItem(storageKey, result.current.versions[0].id);

    const restored = renderHook(() => useDocVersion());

    expect(restored.result.current.selectedVersion.id).toBe(result.current.versions[0].id);
  });

  it('falls back to the default version when storage contains an unknown version', () => {
    localStorage.setItem(storageKey, 'not-a-real-version');

    const { result } = renderHook(() => useDocVersion());

    expect(result.current.selectedVersion).toEqual(result.current.versions[0]);
  });

  it('persists version selection changes', () => {
    const { result } = renderHook(() => useDocVersion());
    const nextVersion = result.current.versions[0];

    act(() => {
      result.current.setVersion(nextVersion);
    });

    expect(result.current.selectedVersion).toEqual(nextVersion);
    expect(localStorage.getItem(storageKey)).toBe(nextVersion.id);
  });
});
