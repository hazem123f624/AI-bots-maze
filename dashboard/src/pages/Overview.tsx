import { type Overview as Summary, type Priority, type Project, query } from '../api.ts';
import { usePoll } from '../hooks.ts';
import { Bars, ErrorBox } from '../ui.tsx';
import { IncidentTable } from './Incidents.tsx';

function Tile({ label, value, note }: { label: string; value: string | number; note?: string }) {
  return (
    <div className="card tile">
      <span className="muted">{label}</span>
      <strong>{value}</strong>
      {note && <span className="muted">{note}</span>}
    </div>
  );
}

const priorities: Priority[] = ['critical', 'high', 'medium', 'low'];

export function Overview({ project }: { project?: Project }) {
  const { data, error } = usePoll<Summary>('/overview' + query({ project_id: project?.id }));
  if (!data) return error ? <ErrorBox error={error} /> : <p className="muted">Loading…</p>;
  const open = data.open_incidents_by_priority;
  const total = open.reduce((sum, c) => sum + c.count, 0);
  return (
    <>
      <h1>Overview {project && <span className="muted">· {project.name}</span>}</h1>
      <ErrorBox error={error} />
      <div className="tiles">
        <Tile label="Open incidents" value={total} />
        <Tile label="Agents online" value={`${data.agents_online} of ${data.agents}`} />
        <Tile label="Events, last 24 hours" value={data.events_24h.toLocaleString()} />
        <Tile label="Projects" value={data.projects} />
      </div>
      <div className="columns">
        <section className="card">
          <h2>Open incidents by priority</h2>
          <Bars empty="No open incidents."
            bars={priorities.flatMap((p) => open.filter((c) => c.name === p).map((c) => ({ label: p, value: c.count, tone: p })))} />
        </section>
        <section className="card">
          <h2>Event types, last 24 hours</h2>
          <Bars empty="No events in the last 24 hours."
            bars={data.event_types_24h.map((c) => ({ label: c.name, value: c.count }))} />
        </section>
      </div>
      <section className="card">
        <h2>Latest incidents</h2>
        <IncidentTable incidents={data.recent_incidents} />
      </section>
    </>
  );
}
