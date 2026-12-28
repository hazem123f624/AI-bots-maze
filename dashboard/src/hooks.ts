import { useCallback, useEffect, useState, useSyncExternalStore } from 'react';
import { api } from './api.ts';

const subscribe = (changed: () => void) => {
  window.addEventListener('hashchange', changed);
  return () => window.removeEventListener('hashchange', changed);
};

/** The path after "#", split: "#/incidents/x" gives ["incidents", "x"]. */
export function useRoute(): string[] {
  const hash = useSyncExternalStore(subscribe, () => window.location.hash);
  return hash.replace(/^#\/?/, '').split('/').filter(Boolean).map(decodeURIComponent);
}

const refreshEvery = 5000;

/**
 * Fetches a path and fetches it again every few seconds while the page is
 * visible. A null path fetches nothing.
 */
export function usePoll<T>(path: string | null) {
  const [state, setState] = useState<{ path: string | null; data?: T; error?: string }>({ path });
  const [version, setVersion] = useState(0);
  const reload = useCallback(() => setVersion((v) => v + 1), []);
  useEffect(() => {
    if (path === null) return;
    let stopped = false;
    const load = () =>
      api<T>('GET', path).then(
        (data) => !stopped && setState({ path, data }),
        (error: Error) => !stopped && setState((old) => ({ ...(old.path === path ? old : {}), path, error: error.message })),
      );
    void load();
    const timer = setInterval(() => document.visibilityState === 'visible' && void load(), refreshEvery);
    return () => {
      stopped = true;
      clearInterval(timer);
    };
  }, [path, version]);
  // Never show the data of another path while the new one loads.
  const current = state.path === path ? state : { path };
  return { data: current.data, error: current.error, reload };
}
