import { useState } from 'react';
import type { Canary, Decoy, Project } from '../api.ts';
import { usePoll } from '../hooks.ts';
import { Badge, ErrorBox, Table, when } from '../ui.tsx';

const perPage = 50;

/** Search, status filter and paging over a list already loaded. */
function useList<T extends { status: string }>(items: T[] | undefined, text: (item: T) => string) {
  const [search, setSearch] = useState('');
  const [status, setStatus] = useState('');
  const [page, setPage] = useState(0);
  const found = (items ?? []).filter((i) =>
    (!status || i.status === status) && text(i).toLowerCase().includes(search.toLowerCase()));
  const pageCount = Math.max(1, Math.ceil(found.length / perPage));
  const at = Math.min(page, pageCount - 1);
  const statuses = [...new Set((items ?? []).map((i) => i.status))].sort();
  return {
    shown: found.slice(at * perPage, (at + 1) * perPage),
    filters: (
      <div className="filters">
        <label>Search<input value={search} onChange={(e) => { setSearch(e.target.value); setPage(0); }} /></label>
        <label>Status
          <select value={status} onChange={(e) => { setStatus(e.target.value); setPage(0); }}>
            <option value="">any</option>
            {statuses.map((s) => <option key={s}>{s}</option>)}
          </select>
        </label>
      </div>
    ),
    pager: (
      <nav className="pager" aria-label="Pages">
        <button disabled={at === 0} onClick={() => setPage(at - 1)}>Previous</button>
        <span className="muted">Page {at + 1} of {pageCount} · {found.length} found</span>
        <button disabled={at + 1 >= pageCount} onClick={() => setPage(at + 1)}>Next</button>
      </nav>
    ),
  };
}

const state = (status: string) => <Badge tone={status === 'active' ? 'good' : 'warning'}>{status}</Badge>;

export function Decoys({ project }: { project: Project }) {
  const { data, error } = usePoll<{ items: Decoy[] }>(`/projects/${project.id}/decoys`);
  const list = useList(data?.items, (d) => `${d.name} ${d.kind} ${d.agent_id} ${d.set_id ?? ''}`);
  return (
    <>
      <h1>Decoy Manager</h1>
      <ErrorBox error={error} />
      <section className="card">
        {list.filters}
        <Table columns={['Name', 'Kind', 'Status', 'Set', 'Agent', 'Reported']} empty="No decoys reported."
          rows={list.shown.map((d) => (
            <tr key={d.agent_id + d.resource_id}>
              <td><code>{d.name}</code></td>
              <td>{d.kind}</td>
              <td>{state(d.status)}</td>
              <td><code>{d.set_id || 'declared by an application'}</code></td>
              <td><code>{d.agent_id}</code></td>
              <td>{when(d.updated_at)}</td>
            </tr>
          ))} />
        {list.pager}
      </section>
      <section className="card">
        <h2>Creating and retiring decoys</h2>
        <p>This is done on the agent's host. The server has no way to write files there, on purpose.</p>
        <pre>{'dsf-agent decoys create -config /etc/dsf/dsf.json\ndsf-agent decoys retire -config /etc/dsf/dsf.json <set id>'}</pre>
      </section>
    </>
  );
}

export function Canaries({ project }: { project: Project }) {
  const { data, error } = usePoll<{ items: Canary[] }>(`/projects/${project.id}/canaries`);
  const list = useList(data?.items, (c) => `${c.id} ${c.type} ${c.agent_id} ${c.set_id ?? ''}`);
  return (
    <>
      <h1>Canary Credentials</h1>
      <p className="muted">Synthetic credentials that open nothing. The server holds their identifiers, never their values.</p>
      <ErrorBox error={error} />
      <section className="card">
        {list.filters}
        <Table columns={['ID', 'Type', 'Status', 'Set', 'Agent', 'Reported']} empty="No canaries reported."
          rows={list.shown.map((c) => (
            <tr key={c.agent_id + c.id}>
              <td><code>{c.id}</code></td>
              <td>{c.type}</td>
              <td>{state(c.status)}</td>
              <td><code>{c.set_id || '—'}</code></td>
              <td><code>{c.agent_id}</code></td>
              <td>{when(c.updated_at)}</td>
            </tr>
          ))} />
        {list.pager}
      </section>
      <section className="card">
        <h2>Issuing and revoking</h2>
        <p>On the agent's host. A value is printed once, to plant where you choose.</p>
        <pre>{'dsf-agent canary issue -config /etc/dsf/dsf.json api_token\ndsf-agent canary rotate -config /etc/dsf/dsf.json <id>\ndsf-agent canary revoke -config /etc/dsf/dsf.json <id>'}</pre>
      </section>
    </>
  );
}
