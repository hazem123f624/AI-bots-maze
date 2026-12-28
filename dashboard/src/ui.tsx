import { type ReactNode, useState } from 'react';
import type { Page, Priority } from './api.ts';
import { usePoll } from './hooks.ts';

export function ErrorBox({ error }: { error?: string }) {
  return error ? <p className="error" role="alert">{error}</p> : null;
}

export const when = (value?: string | null) => (value ? new Date(value).toLocaleString() : '—');

const marks: Record<Priority, string> = { low: '○', medium: '◐', high: '▲', critical: '✖' };

/** Priority is told by a shape and a word, not by colour alone. */
export function PriorityBadge({ priority }: { priority: Priority }) {
  return (
    <span className="badge">
      <span className={`mark ${priority}`} aria-hidden="true">{marks[priority]}</span> {priority}
    </span>
  );
}

export function Badge({ tone, children }: { tone?: 'good' | 'warning' | 'critical'; children: ReactNode }) {
  return (
    <span className="badge">
      {tone && <span className={`mark ${tone}`} aria-hidden="true">●</span>} {children}
    </span>
  );
}

export function Table({ columns, rows, empty }: { columns: string[]; rows: ReactNode[]; empty: string }) {
  if (rows.length === 0) return <p className="muted">{empty}</p>;
  return (
    <div className="scroll">
      <table>
        <thead>
          <tr>{columns.map((c) => <th key={c} scope="col">{c}</th>)}</tr>
        </thead>
        <tbody>{rows}</tbody>
      </table>
    </div>
  );
}

/** A newest-first list with pages; the current page refreshes itself. */
export function usePages<T>(path: string | null) {
  const [stack, setStack] = useState<{ path: string | null; cursors: string[] }>({ path, cursors: [] });
  const cursors = stack.path === path ? stack.cursors : [];
  const cursor = cursors.at(-1);
  const full = path === null || !cursor ? path : `${path}${path.includes('?') ? '&' : '?'}cursor=${encodeURIComponent(cursor)}`;
  const { data, error, reload } = usePoll<Page<T>>(full);
  const pager = (
    <nav className="pager" aria-label="Pages">
      <button disabled={cursors.length === 0} onClick={() => setStack({ path, cursors: cursors.slice(0, -1) })}>
        Newer
      </button>
      <span className="muted">Page {cursors.length + 1}</span>
      <button disabled={!data?.next_cursor} onClick={() => setStack({ path, cursors: [...cursors, data!.next_cursor!] })}>
        Older
      </button>
    </nav>
  );
  return { items: data?.items, error, reload, pager };
}

/** Runs an action and shows why it failed. */
export function useAction(after?: () => void) {
  const [error, setError] = useState<string>();
  const [busy, setBusy] = useState(false);
  const run = async (action: () => Promise<unknown>) => {
    setBusy(true);
    setError(undefined);
    try {
      await action();
      after?.();
      return true;
    } catch (e) {
      setError((e as Error).message);
      return false;
    } finally {
      setBusy(false);
    }
  };
  return { run, error, busy };
}

export function Secret({ label, value }: { label: string; value: string }) {
  return (
    <div className="secret">
      <strong>{label}</strong> <span className="muted">Shown once. Copy it now.</span>
      <pre>{value}</pre>
    </div>
  );
}

export interface Bar { label: string; value: number; tone?: string }

/** One series of magnitudes: thin bars from a common baseline, each labelled. */
export function Bars({ bars, empty }: { bars: Bar[]; empty: string }) {
  if (bars.length === 0) return <p className="muted">{empty}</p>;
  const max = Math.max(...bars.map((b) => b.value), 1);
  return (
    <ul className="bars">
      {bars.map((b) => (
        <li key={b.label} title={`${b.label}: ${b.value}`}>
          <span className="bar-label">{b.label}</span>
          <span className="bar-track">
            <span className={`bar ${b.tone ?? ''}`} style={{ width: `${(100 * b.value) / max}%` }} />
          </span>
          <span className="bar-value">{b.value.toLocaleString()}</span>
        </li>
      ))}
    </ul>
  );
}
