// The shared scenario of tests/compatibility. Usage: node compat.mjs <socket> <value>
import { DsfClient } from '../src/index.js';

const [socketPath, value] = process.argv.slice(2);
const client = new DsfClient({ socketPath, integration: 'compat-sdk', timeoutMs: 2000 });
const actorRef = DsfClient.actorRef('session-42', 'key');
const id = await client.registerResource('configuration', 'routes/admin');
console.log(JSON.stringify({
  resource_id: id,
  interaction: await client.interaction(id, 'read', { actorRef }),
  event: await client.event('filesystem.path_traversal_attempted', 'high',
    { metadata: { route: '/files', attempts: 3 }, actorRef }),
  canary: await client.checkCanary(value, { used: true, actorRef }),
  ordinary: await client.checkCanary('hunter2'),
  unknown: await client.interaction('res_absent', 'read'),
  actor: actorRef,
}));
