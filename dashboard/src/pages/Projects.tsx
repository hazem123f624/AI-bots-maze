import type { FormEvent } from 'react';
import { allows, api, type Project, type User } from '../api.ts';
import { ErrorBox, Table, useAction, when } from '../ui.tsx';

export function Projects({ user, projects, current, choose, reload }: {
  user: User; projects?: Project[]; current?: string; choose: (id: string) => void; reload: () => void;
}) {
  const { run, error, busy } = useAction(reload);
  const create = (e: FormEvent<HTMLFormElement>) => {
    e.preventDefault();
    const form = e.currentTarget;
    const data = new FormData(form);
    void run(async () => {
      const made = await api<Project>('POST', '/projects',
        { name: data.get('name'), retention_days: Number(data.get('retention')) });
      choose(made.id);
      form.reset();
    });
  };
  return (
    <>
      <h1>Projects</h1>
      <section className="card">
        <Table columns={['Name', 'Retention', 'Created', '']} empty="No projects yet."
          rows={(projects ?? []).map((p) => (
            <tr key={p.id}>
              <td>{p.name}</td>
              <td>{p.retention_days} days</td>
              <td>{when(p.created_at)}</td>
              <td>{p.id === current ? <span className="muted">selected</span> : <button onClick={() => choose(p.id)}>Select</button>}</td>
            </tr>
          ))} />
      </section>
      {allows(user.role, 'admin') && (
        <form className="card filters" onSubmit={create}>
          <label>Name<input name="name" required maxLength={100} /></label>
          <label>Keep events for (days)<input name="retention" type="number" min={1} max={3650} defaultValue={90} required /></label>
          <button type="submit" disabled={busy}>Create project</button>
          <ErrorBox error={error} />
        </form>
      )}
    </>
  );
}
