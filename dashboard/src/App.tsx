import { type FormEvent, useCallback, useEffect, useState } from 'react';
import { allows, api, type Page, type Project, type Notification, type User, whenSignedOut } from './api.ts';
import { usePoll, useRoute } from './hooks.ts';
import { ErrorBox, useAction } from './ui.tsx';
import { Overview } from './pages/Overview.tsx';
import { Projects } from './pages/Projects.tsx';
import { Agents } from './pages/Agents.tsx';
import { Canaries, Decoys } from './pages/Inventory.tsx';
import { Events } from './pages/Events.tsx';
import { IncidentDetail, Incidents } from './pages/Incidents.tsx';
import { AlertRules } from './pages/AlertRules.tsx';
import { AuditLogs, Integrations, Settings } from './pages/Admin.tsx';

const pages = [
  ['', 'Overview'], ['projects', 'Projects'], ['agents', 'Agents'], ['decoys', 'Decoy Manager'],
  ['canaries', 'Canary Credentials'], ['events', 'Security Events'], ['incidents', 'Incidents'],
  ['alerts', 'Alert Rules'], ['integrations', 'Integrations'], ['audit', 'Audit Logs'], ['settings', 'System Settings'],
] as const;

const storedProject = 'dsf.project';

export function App() {
  // undefined while unknown, null when signed out.
  const [user, setUser] = useState<User | null>();
  useEffect(() => {
    whenSignedOut(() => setUser(null));
    api<User>('GET', '/auth/me').then(setUser, () => setUser(null));
  }, []);
  if (user === undefined) return <p className="centred muted">Loading…</p>;
  if (user === null) return <SignIn onSignedIn={setUser} />;
  return <Shell user={user} onSignedOut={() => setUser(null)} />;
}

function SignIn({ onSignedIn }: { onSignedIn: (u: User) => void }) {
  const { run, error, busy } = useAction();
  const submit = (e: FormEvent<HTMLFormElement>) => {
    e.preventDefault();
    const form = new FormData(e.currentTarget);
    void run(async () =>
      onSignedIn(await api<User>('POST', '/auth/login', { email: form.get('email'), password: form.get('password') })));
  };
  return (
    <main className="centred">
      <form className="card stack" onSubmit={submit}>
        <h1>DSF Dashboard</h1>
        <label>Email<input name="email" type="email" autoComplete="username" required /></label>
        <label>Password<input name="password" type="password" autoComplete="current-password" required /></label>
        <button type="submit" disabled={busy}>Sign in</button>
        <ErrorBox error={error} />
      </form>
    </main>
  );
}

function Shell({ user, onSignedOut }: { user: User; onSignedOut: () => void }) {
  const [page = '', argument] = useRoute();
  const [chosen, setChosen] = useState(() => localStorage.getItem(storedProject) ?? '');
  const [menu, setMenu] = useState(false);
  const projects = usePoll<Page<Project>>('/projects');
  const project = projects.data?.items.find((p) => p.id === chosen) ?? projects.data?.items[0];
  const choose = useCallback((id: string) => {
    localStorage.setItem(storedProject, id);
    setChosen(id);
  }, []);
  const notifications = usePoll<Page<Notification>>(project ? `/projects/${project.id}/notifications?limit=50` : null);
  const unread = notifications.data?.items.filter((n) => !n.acknowledged_at).length ?? 0;
  useEffect(() => setMenu(false), [page, argument]);

  const content = () => {
    switch (page) {
      case '': return <Overview project={project} />;
      case 'projects': return <Projects user={user} projects={projects.data?.items} current={project?.id}
        choose={choose} reload={projects.reload} />;
      case 'integrations': return <Integrations />;
      case 'audit': return <AuditLogs user={user} />;
      case 'settings': return <Settings user={user} project={project} />;
      case 'incidents':
        if (argument) return <IncidentDetail user={user} id={argument} />;
    }
    if (!project) return <p className="muted">Create a project first, on the <a href="#/projects">Projects</a> page.</p>;
    switch (page) {
      case 'agents': return <Agents user={user} project={project} />;
      case 'decoys': return <Decoys project={project} />;
      case 'canaries': return <Canaries project={project} />;
      case 'events': return <Events project={project} />;
      case 'incidents': return <Incidents project={project} />;
      case 'alerts': return <AlertRules user={user} project={project} />;
      default: return <p>There is no such page. <a href="#/">Go to the overview.</a></p>;
    }
  };

  return (
    <div className="shell">
      <header>
        <button className="menu" aria-expanded={menu} onClick={() => setMenu(!menu)}>Menu</button>
        <strong>DSF</strong>
        <label className="switcher">
          Project
          <select value={project?.id ?? ''} onChange={(e) => choose(e.target.value)}>
            {projects.data?.items.map((p) => <option key={p.id} value={p.id}>{p.name}</option>)}
          </select>
        </label>
        <a href="#/alerts">Notifications{unread > 0 && <span className="count">{unread}</span>}</a>
        <span className="muted who">{user.email} ({user.role})</span>
        <button onClick={() => void api('POST', '/auth/logout').finally(onSignedOut)}>Sign out</button>
      </header>
      <nav className={menu ? 'side open' : 'side'} aria-label="Pages">
        {pages.filter(([path]) => path !== 'audit' || allows(user.role, 'admin')).map(([path, title]) => (
          <a key={path} href={`#/${path}`} aria-current={page === path ? 'page' : undefined}>{title}</a>
        ))}
      </nav>
      <main>
        <ErrorBox error={projects.error} />
        {content()}
      </main>
    </div>
  );
}
