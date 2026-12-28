import { type FormEvent, useState } from 'react';
import { allows, api, type AuditEntry, type Project, type System, type User } from '../api.ts';
import { usePoll } from '../hooks.ts';
import { ErrorBox, Table, useAction, usePages, when } from '../ui.tsx';

export function Integrations() {
  return (
    <>
      <h1>Integrations</h1>
      <section className="card">
        <h2>Applications</h2>
        <p>An application tells its local agent what it sees, through an SDK. The agent keeps the events while the server is away.</p>
        <Table columns={['Language', 'Package', 'Example']} empty=""
          rows={[['PHP 8.2+', 'sdk/php', 'examples/laravel'], ['Node.js 18+', 'sdk/nodejs', 'examples/express'],
            ['Python 3.10+', 'sdk/python', 'examples/fastapi']].map(([language, path, example]) => (
              <tr key={path}><td>{language}</td><td><code>{path}</code></td><td><code>{example}</code></td></tr>
            ))} />
        <p>See <code>docs/integrations/SDKS.md</code> in the DSF source.</p>
      </section>
      <section className="card">
        <h2>Alert channels</h2>
        <p>Email, Slack, Discord, signed webhooks and dashboard notifications are set up per project on the <a href="#/alerts">Alert Rules</a> page.</p>
        <p>A signed webhook carries <code>X-DSF-Signature</code>: HMAC-SHA256 of the value of <code>X-DSF-Timestamp</code>, a dot, and the body.</p>
      </section>
    </>
  );
}

export function AuditLogs({ user }: { user: User }) {
  const entries = usePages<AuditEntry>(allows(user.role, 'admin') ? '/audit-logs?limit=50' : null);
  const [search, setSearch] = useState('');
  if (!allows(user.role, 'admin')) return <p>Only administrators can read the audit log.</p>;
  const shown = (entries.items ?? []).filter((e) => `${e.actor} ${e.action} ${e.target}`.toLowerCase().includes(search.toLowerCase()));
  return (
    <>
      <h1>Audit Logs</h1>
      <section className="card">
        <div className="filters"><label>Search this page<input value={search} onChange={(e) => setSearch(e.target.value)} /></label></div>
        <ErrorBox error={entries.error} />
        <Table columns={['When', 'Who', 'Action', 'Target', 'Address']} empty="Nothing recorded."
          rows={shown.map((e) => (
            <tr key={e.id}>
              <td>{when(e.created_at)}</td><td>{e.actor}</td><td>{e.action}</td>
              <td><code>{e.target || '—'}</code></td><td>{e.ip || '—'}</td>
            </tr>
          ))} />
        {entries.pager}
      </section>
    </>
  );
}

function Users({ user }: { user: User }) {
  const users = usePoll<{ items: User[] }>('/users');
  const action = useAction(users.reload);
  const create = (e: FormEvent<HTMLFormElement>) => {
    e.preventDefault();
    const form = e.currentTarget;
    const data = new FormData(form);
    void action.run(async () => {
      await api('POST', '/users', { email: data.get('email'), password: data.get('password'), role: data.get('role') });
      form.reset();
    });
  };
  const owner = user.role === 'owner';
  return (
    <section className="card">
      <h2>Users</h2>
      <ErrorBox error={users.error ?? action.error} />
      <Table columns={['Email', 'Role', 'State', ...(owner ? [''] : [])]} empty="No users."
        rows={(users.data?.items ?? []).map((u) => (
          <tr key={u.id}>
            <td>{u.email}</td><td>{u.role}</td><td>{u.disabled_at ? 'disabled' : 'active'}</td>
            {owner && (
              <td>{u.role !== 'owner' && !u.disabled_at &&
                <button onClick={() => window.confirm(`Disable ${u.email}?`) && void action.run(() => api('DELETE', `/users/${u.id}`))}>Disable</button>}</td>
            )}
          </tr>
        ))} />
      {owner && (
        <form className="filters" onSubmit={create}>
          <label>Email<input name="email" type="email" required autoComplete="off" /></label>
          <label>Password (12 or more)<input name="password" type="password" minLength={12} maxLength={256} required autoComplete="new-password" /></label>
          <label>Role
            <select name="role" defaultValue="analyst">{['viewer', 'analyst', 'admin'].map((r) => <option key={r}>{r}</option>)}</select>
          </label>
          <button type="submit" disabled={action.busy}>Add user</button>
        </form>
      )}
    </section>
  );
}

function Password() {
  const action = useAction();
  const [done, setDone] = useState(false);
  const submit = (e: FormEvent<HTMLFormElement>) => {
    e.preventDefault();
    const form = e.currentTarget;
    const data = new FormData(form);
    setDone(false);
    void action.run(async () => {
      await api('POST', '/auth/password', { current_password: data.get('current'), new_password: data.get('new') });
      form.reset();
      setDone(true);
    });
  };
  return (
    <section className="card">
      <h2>Your password</h2>
      <form className="filters" onSubmit={submit}>
        <label>Current password<input name="current" type="password" required autoComplete="current-password" /></label>
        <label>New password (12 or more)<input name="new" type="password" minLength={12} maxLength={256} required autoComplete="new-password" /></label>
        <button type="submit" disabled={action.busy}>Change password</button>
      </form>
      <ErrorBox error={action.error} />
      {done && <p role="status">Changed. Your other sessions are signed out.</p>}
    </section>
  );
}

function Policy({ user, project }: { user: User; project: Project }) {
  const policy = usePoll<unknown>(`/projects/${project.id}/policies`);
  const [draft, setDraft] = useState<{ project: string; text: string }>();
  const action = useAction(() => { setDraft(undefined); policy.reload(); });
  const text = draft?.project === project.id ? draft.text : JSON.stringify(policy.data ?? {}, null, 2);
  const admin = allows(user.role, 'admin');
  return (
    <section className="card stack">
      <h2>Correlation and risk policy of {project.name}</h2>
      <p className="muted">How long events stay related, what each indicator adds, and when an incident opens.</p>
      <ErrorBox error={policy.error ?? action.error} />
      <textarea aria-label="Policy as JSON" rows={20} spellCheck={false} readOnly={!admin} value={text}
        onChange={(e) => setDraft({ project: project.id, text: e.target.value })} />
      {admin && (
        <div className="row">
          <button disabled={action.busy || draft === undefined}
            onClick={() => void action.run(async () => api('POST', `/projects/${project.id}/policies`, JSON.parse(text)))}>
            Save policy
          </button>
          <button disabled={draft === undefined} onClick={() => setDraft(undefined)}>Discard changes</button>
        </div>
      )}
    </section>
  );
}

export function Settings({ user, project }: { user: User; project?: Project }) {
  const system = usePoll<System>('/system');
  return (
    <>
      <h1>System Settings</h1>
      <section className="card">
        <h2>Server</h2>
        <dl>
          <dt>Organisation</dt><dd>{user.organization}</dd>
          <dt>Version</dt><dd>{system.data?.version ?? '—'}</dd>
          <dt>Event schema</dt><dd>{system.data?.event_schema_version ?? '—'}</dd>
          <dt>Session length</dt><dd>{system.data ? `${system.data.session_hours} hours` : '—'}</dd>
        </dl>
        <p className="muted">Mail, TLS and keys are set in the server's configuration file.</p>
      </section>
      <Password />
      {project && <Policy user={user} project={project} />}
      {allows(user.role, 'admin') && <Users user={user} />}
    </>
  );
}
