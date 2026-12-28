import { useState } from 'react';
import { type Project, query, type SecurityEvent } from '../api.ts';
import { ErrorBox, Table, usePages, when } from '../ui.tsx';

export function EventRow({ event, open }: { event: SecurityEvent; open?: boolean }) {
  return (
    <tr>
      <td>{when(event.observed_at)}</td>
      <td><code>{event.event_type}</code></td>
      <td>{event.severity}</td>
      <td><code>{event.resource_id ?? '—'}</code></td>
      <td><code>{event.actor_ref ?? '—'}</code></td>
      <td>
        {event.integration}
        <details open={open}>
          <summary>Details</summary>
          <pre>{JSON.stringify(event.event, null, 2)}</pre>
        </details>
      </td>
    </tr>
  );
}

export const eventColumns = ['Time', 'Type', 'Severity', 'Resource', 'Actor', 'Source'];

export function Events({ project }: { project: Project }) {
  const [severity, setSeverity] = useState('');
  const [search, setSearch] = useState('');
  const [actor, setActor] = useState('');
  const events = usePages<SecurityEvent>(`/projects/${project.id}/events${query({ limit: '25', severity, q: search, actor_ref: actor })}`);
  return (
    <>
      <h1>Security Events</h1>
      <section className="card">
        <div className="filters">
          <label>Search<input value={search} maxLength={200} onChange={(e) => setSearch(e.target.value)} placeholder="type, resource, source" /></label>
          <label>Actor<input value={actor} maxLength={64} onChange={(e) => setActor(e.target.value)} placeholder="actor_…" /></label>
          <label>Lowest severity
            <select value={severity} onChange={(e) => setSeverity(e.target.value)}>
              <option value="">any</option>
              {['low', 'medium', 'high', 'critical'].map((s) => <option key={s}>{s}</option>)}
            </select>
          </label>
        </div>
        <ErrorBox error={events.error} />
        <Table columns={eventColumns} empty="No matching events."
          rows={(events.items ?? []).map((e) => <EventRow key={e.event_id} event={e} />)} />
        {events.pager}
      </section>
    </>
  );
}
