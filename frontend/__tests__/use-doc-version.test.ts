import { act, renderHook } from '@testing-library/react';
import { useDocVersion } from '../hooks/useDocVersion';

jest.mock('../data/versions.json', () => [
  {
    id: 'v0.1.4',
    name: 'v0.1.4',
    label: 'Latest (v0.1.4)',
    isLatest: true,
  },
  {
    id: 'v0.1.3',
    name: 'v0.1.3',
    label: 'v0.1.3',
    isLatest: false,
  },
]);

const storageKey = 'soroban-zk-doc-version';

describe('useDocVersion', () => {
  beforeEach(() => {
    localStorage.clear();
  });

  it('uses the latest configured version by default', () => {
    const { result } = renderHook(() => useDocVersion());

    expect(result.current.versions).toHaveLength(2);
    expect(result.current.selectedVersion).toEqual(result.current.versions[0]);
    expect(result.current.selectedVersion.isLatest).toBe(true);
  });

  it('restores a valid persisted non-default version', () => {
    localStorage.setItem(storageKey, 'v0.1.3');

    const { result } = renderHook(() => useDocVersion());

    expect(result.current.selectedVersion.id).toBe('v0.1.3');
    expect(result.current.selectedVersion).not.toEqual(result.current.versions[0]);
  });

  it('falls back to the default version when storage contains an unknown version', () => {
    localStorage.setItem(storageKey, 'not-a-real-version');

    const { result } = renderHook(() => useDocVersion());

    expect(result.current.selectedVersion).toEqual(result.current.versions[0]);
  });

  it('persists version selection changes', () => {
    const { result } = renderHook(() => useDocVersion());
    const nextVersion = result.current.versions[1];

    act(() => {
      result.current.setVersion(nextVersion);
    });

    expect(result.current.selectedVersion).toEqual(nextVersion);
    expect(localStorage.getItem(storageKey)).toBe(nextVersion.id);
  });
});
