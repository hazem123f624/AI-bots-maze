import { useState } from 'react';
import { allows, api, type Incident, type Project, query, type SecurityEvent, type Status, type User } from '../api.ts';
import { usePoll } from '../hooks.ts';
import { Badge, ErrorBox, PriorityBadge, Table, useAction, usePages, when } from '../ui.tsx';
import { eventColumns, EventRow } from './Events.tsx';

const statuses: Status[] = ['open', 'acknowledged', 'investigating', 'resolved', 'false_positive'];
const words = (s: string) => s.replaceAll('_', ' ');

export function IncidentTable({ incidents }: { incidents: Incident[] }) {
  return (
    <Table columns={['Incident', 'Priority', 'Score', 'Status', 'Last activity']} empty="No incidents."
      rows={incidents.map((i) => (
        <tr key={i.id}>
          <td><a href={`#/incidents/${encodeURIComponent(i.id)}`}>{i.title}</a></td>
          <td><PriorityBadge priority={i.priority} /></td>
          <td>{i.score}</td>
          <td>{words(i.status)}</td>
          <td>{when(i.last_event_at)}</td>
        </tr>
      ))} />
  );
}

export function Incidents({ project }: { project: Project }) {
  const [status, setStatus] = useState('');
  const [priority, setPriority] = useState('');
  const incidents = usePages<Incident>(`/projects/${project.id}/incidents${query({ limit: '25', status, priority })}`);
  return (
    <>
      <h1>Incidents</h1>
      <section className="card">
        <div className="filters">
          <label>Status
            <select value={status} onChange={(e) => setStatus(e.target.value)}>
              <option value="">any</option>
              {statuses.map((s) => <option key={s} value={s}>{words(s)}</option>)}
            </select>
          </label>
          <label>Priority
            <select value={priority} onChange={(e) => setPriority(e.target.value)}>
              <option value="">any</option>
              {['critical', 'high', 'medium', 'low'].map((p) => <option key={p}>{p}</option>)}
            </select>
          </label>
        </div>
        <ErrorBox error={incidents.error} />
        <IncidentTable incidents={incidents.items ?? []} />
        {incidents.pager}
      </section>
    </>
  );
}

export function IncidentDetail({ user, id }: { user: User; id: string }) {
  const { data, error, reload } = usePoll<{ incident: Incident; events: SecurityEvent[] }>(`/incidents/${encodeURIComponent(id)}`);
  const action = useAction(reload);
  if (!data) return error ? <ErrorBox error={error} /> : <p className="muted">Loading…</p>;
  const { incident, events } = data;
  return (
    <>
      <p><a href="#/incidents">← All incidents</a></p>
      <h1>{incident.title}</h1>
      <p className="row">
        <PriorityBadge priority={incident.priority} />
        <Badge>{words(incident.status)}</Badge>
        <span className="muted">{when(incident.first_event_at)} to {when(incident.last_event_at)}</span>
      </p>
      <ErrorBox error={error ?? action.error} />
      {allows(user.role, 'analyst') && (
        <div className="row" role="group" aria-label="Set status">
          {statuses.map((s) => (
            <button key={s} disabled={action.busy || s === incident.status}
              onClick={() => void action.run(() => api('PATCH', `/incidents/${encodeURIComponent(id)}`, { status: s }))}>
              {words(s)}
            </button>
          ))}
        </div>
      )}
      <section className="card">
        <h2>Why the risk score is {incident.score} of 100</h2>
        <p className="muted">The score helps decide what to look at first. It does not prove malicious intent.</p>
        <Table columns={['Indicator', 'Points', 'What was seen', 'Events']} empty="No contributions."
          rows={incident.assessment.contributions.map((c) => (
            <tr key={c.indicator}>
              <td>{words(c.indicator)}</td>
              <td>+{c.points}</td>
              <td>{c.explanation}</td>
              <td>{c.event_ids.length}</td>
            </tr>
          ))} />
        {incident.assessment.rules?.map((r) => <p key={r}>Rule matched: <strong>{r}</strong></p>)}
        <p>These events belong together because of {incident.assessment.grouped_by}.</p>
      </section>
      <section className="card">
        <h2>Timeline</h2>
        <Table columns={eventColumns} empty="The events have passed their retention period."
          rows={events.map((e) => <EventRow key={e.event_id} event={e} />)} />
      </section>
    </>
  );
}
