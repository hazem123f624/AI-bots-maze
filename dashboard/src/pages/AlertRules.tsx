import { type FormEvent, useState } from 'react';
import { allows, api, type Channel, type Notification, type Project, type Rule, type User } from '../api.ts';
import { usePoll } from '../hooks.ts';
import { Badge, ErrorBox, PriorityBadge, Table, useAction, usePages, when } from '../ui.tsx';

export function AlertRules({ user, project }: { user: User; project: Project }) {
  const rules = usePoll<{ items: Rule[] }>(`/projects/${project.id}/alert-rules`);
  const notifications = usePages<Notification>(`/projects/${project.id}/notifications?limit=25`);
  const action = useAction(() => { rules.reload(); notifications.reload(); });
  const admin = allows(user.role, 'admin');
  const [channel, setChannel] = useState<Channel>('dashboard');

  const create = (e: FormEvent<HTMLFormElement>) => {
    e.preventDefault();
    const form = e.currentTarget;
    const data = new FormData(form);
    void action.run(async () => {
      await api('POST', `/projects/${project.id}/alert-rules`, {
        name: data.get('name'), channel, min_priority: data.get('priority'),
        target: data.get('target') ?? '', secret: data.get('secret') ?? '',
      });
      form.reset();
    });
  };

  return (
    <>
      <h1>Alert Rules</h1>
      <ErrorBox error={rules.error ?? action.error} />
      <section className="card">
        <Table columns={['Name', 'Channel', 'From priority', 'Destination', 'State', ...(admin ? [''] : [])]}
          empty="No rules: incidents are listed, but nobody is told."
          rows={(rules.data?.items ?? []).map((r) => (
            <tr key={r.id}>
              <td>{r.name}</td>
              <td>{r.channel}{r.signed && ' (signed)'}</td>
              <td><PriorityBadge priority={r.min_priority} /></td>
              <td><code>{r.destination || '—'}</code></td>
              <td><Badge tone={r.enabled ? 'good' : 'warning'}>{r.enabled ? 'on' : 'off'}</Badge></td>
              {admin && (
                <td className="actions">
                  <button onClick={() => void action.run(() => api('PATCH', `/alert-rules/${r.id}`, { enabled: !r.enabled }))}>
                    {r.enabled ? 'Turn off' : 'Turn on'}
                  </button>
                  <button onClick={() => window.confirm(`Delete the rule "${r.name}" and its notification history?`)
                    && void action.run(() => api('DELETE', `/alert-rules/${r.id}`))}>Delete</button>
                </td>
              )}
            </tr>
          ))} />
      </section>
      {admin && (
        <form className="card filters" onSubmit={create}>
          <label>Name<input name="name" required maxLength={100} /></label>
          <label>Channel
            <select value={channel} onChange={(e) => setChannel(e.target.value as Channel)}>
              {['dashboard', 'email', 'slack', 'discord', 'webhook'].map((c) => <option key={c}>{c}</option>)}
            </select>
          </label>
          <label>From priority
            <select name="priority" defaultValue="high">
              {['low', 'medium', 'high', 'critical'].map((p) => <option key={p}>{p}</option>)}
            </select>
          </label>
          {channel !== 'dashboard' && (
            <label>{channel === 'email' ? 'Address' : 'Webhook URL'}
              <input name="target" type={channel === 'email' ? 'email' : 'url'} required />
            </label>
          )}
          {channel === 'webhook' && <label>Signing secret (optional)<input name="secret" type="password" autoComplete="off" maxLength={256} /></label>}
          <button type="submit" disabled={action.busy}>Add rule</button>
        </form>
      )}
      <section className="card">
        <h2>Notifications</h2>
        <ErrorBox error={notifications.error} />
        <Table columns={['When', 'Incident', 'Rule', 'Delivery', 'Acknowledged']} empty="Nothing has been sent."
          rows={(notifications.items ?? []).map((n) => (
            <tr key={n.id}>
              <td>{when(n.created_at)}</td>
              <td><PriorityBadge priority={n.priority} /> <a href={`#/incidents/${encodeURIComponent(n.incident_id)}`}>{n.title}</a></td>
              <td>{n.rule_name} ({n.channel})</td>
              <td>
                <Badge tone={n.status === 'sent' ? 'good' : n.status === 'failed' ? 'critical' : 'warning'}>{n.status}</Badge>
                {n.last_error && <span className="muted"> {n.last_error}, {n.attempts} tries</span>}
              </td>
              <td>
                {n.acknowledged_at ? `${n.acknowledged_by}, ${when(n.acknowledged_at)}`
                  : allows(user.role, 'analyst') &&
                    <button onClick={() => void action.run(() => api('POST', `/notifications/${n.id}/acknowledge`))}>Acknowledge</button>}
              </td>
            </tr>
          ))} />
        {notifications.pager}
      </section>
    </>
  );
}
