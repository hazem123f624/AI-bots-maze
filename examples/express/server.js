import { DsfClient } from '@dsf/sdk';
import express from 'express';

const dsf = new DsfClient({
  socketPath: process.env.DSF_AGENT_SOCKET ?? '/run/dsf/agent.sock',
  integration: 'express-app',
  logger: (message) => console.warn(message),
});
const actorKey = process.env.DSF_ACTOR_KEY ?? 'change-me';
const actorOf = (req) => DsfClient.actorRef(`${req.ip}|${req.get('user-agent') ?? ''}`, actorKey);

const app = express();
app.use(express.json({ limit: '16kb' }));

// A route nothing in the application links to: whoever asks is looking around.
app.get('/admin/backup', async (req, res) => {
  const id = await dsf.registerResource('configuration', 'routes/admin/backup');
  if (id) await dsf.interaction(id, 'accessed', { actorRef: actorOf(req) });
  res.status(404).json({ error: 'not found' });
});

app.post('/login', async (req, res) => {
  await dsf.checkCanary(req.body?.password, { used: true, actorRef: actorOf(req) });
  res.status(401).json({ error: 'invalid credentials' });
});

app.get('/api/me', async (req, res) => {
  const token = req.get('authorization')?.replace(/^Bearer /i, '');
  await dsf.checkCanary(token, { used: true, actorRef: actorOf(req) });
  res.status(401).json({ error: 'invalid token' });
});

app.get('/files', async (req, res) => {
  const name = String(req.query.name ?? '');
  if (name.split(/[\\/]/).includes('..')) {
    await dsf.event('filesystem.path_traversal_attempted', 'high',
      { metadata: { route: '/files' }, actorRef: actorOf(req) });
  }
  res.status(404).json({ error: 'not found' });
});

const server = app.listen(Number(process.env.PORT ?? 3000), '127.0.0.1', () => {
  console.log(`listening on ${server.address().port}`);
});
