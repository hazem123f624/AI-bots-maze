import { useState } from 'react';
import { type Agent, allows, api, type Project, type User } from '../api.ts';
import { usePoll } from '../hooks.ts';
import { Badge, ErrorBox, Secret, Table, useAction, when } from '../ui.tsx';

function Health({ agent }: { agent: Agent }) {
  if (agent.revoked_at) return <Badge tone="critical">revoked</Badge>;
  if (!agent.online) return <Badge tone="critical">{agent.last_seen_at ? 'offline' : 'never seen'}</Badge>;
  if (agent.health?.status === 'degraded') return <Badge tone="warning">degraded</Badge>;
  return <Badge tone="good">online</Badge>;
}

export function Agents({ user, project }: { user: User; project: Project }) {
  const { data, error, reload } = usePoll<{ items: Agent[] }>(`/projects/${project.id}/agents`);
  const [secret, setSecret] = useState<{ project: string; label: string; value: string }>();
  const action = useAction(reload);
  const admin = allows(user.role, 'admin');
  const enrol = () => void action.run(async () => {
    const { token } = await api<{ token: string }>('POST', `/projects/${project.id}/enrolment-tokens`);
    setSecret({
      project: project.id, label: 'Enrolment token, valid for one hour and one agent',
      value: `echo '${token}' | dsf-agent enroll -server ${window.location.origin} -name my-host -token-file /etc/dsf/token`,
    });
  });
  const rotate = (a: Agent) => void action.run(async () => {
    const { token } = await api<{ token: string }>('POST', `/agents/${a.id}/rotate-token`);
    setSecret({ project: project.id, label: `New token for ${a.name}: put it in its token file`, value: token });
  });
  const revoke = (a: Agent) => {
    if (window.confirm(`Revoke ${a.name}? It can never deliver again; this cannot be undone.`)) {
      void action.run(() => api('DELETE', `/agents/${a.id}`));
    }
  };
  return (
    <>
      <h1>Agents</h1>
      <ErrorBox error={error ?? action.error} />
      <section className="card">
        <Table columns={['Name', 'Health', 'Last seen', 'Version', 'Monitoring', 'Queued at report', 'Problems', ...(admin ? [''] : [])]}
          empty="No agents. Enrol one below."
          rows={(data?.items ?? []).map((a) => (
            <tr key={a.id}>
              <td>{a.name}<br /><code className="muted">{a.id}</code></td>
              <td><Health agent={a} /></td>
              <td>{when(a.last_seen_at)}</td>
              <td>{a.version || '—'}</td>
              <td>{a.health?.monitoring?.mechanism ?? '—'}</td>
              <td>{a.health?.queue?.pending ?? '—'}</td>
              <td>{a.health?.problems?.join('; ') || '—'}</td>
              {admin && (
                <td className="actions">
                  {!a.revoked_at && <><button onClick={() => rotate(a)}>Rotate token</button><button onClick={() => revoke(a)}>Revoke</button></>}
                </td>
              )}
            </tr>
          ))} />
      </section>
      {admin && (
        <section className="card stack">
          <h2>Enrol an agent</h2>
          <p>Create a token, then run the command on the host to be protected.</p>
          <div><button onClick={enrol} disabled={action.busy}>Create enrolment token</button></div>
          {secret?.project === project.id && <Secret label={secret.label} value={secret.value} />}
        </section>
      )}
    </>
  );
}
