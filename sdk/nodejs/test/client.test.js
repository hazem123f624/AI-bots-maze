import assert from 'node:assert/strict';
import { mkdtemp, rm } from 'node:fs/promises';
import net from 'node:net';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { test } from 'node:test';

import { DsfClient } from '../src/index.js';

const canary = 'DSF_SYNTHETIC_APITOKEN_' + 'a'.repeat(32);

test('a missing agent never breaks the application', async () => {
  const messages = [];
  const client = new DsfClient({ socketPath: '/nonexistent/agent.sock', logger: (m) => messages.push(m) });
  assert.equal(await client.health(), null);
  assert.equal(await client.registerResource('configuration', 'routes/admin'), null);
  assert.equal(await client.interaction('res_1', 'read'), false);
  assert.equal(await client.event('decoy.file.read', 'high', { resourceId: 'res_1' }), false);
  assert.equal(await client.checkCanary(canary), false);
  assert.equal(client.lastError, 'agent not reachable');
  assert.equal(messages.length, 1, 'one message per outage');
  assert.ok(!messages[0].includes(canary));
});

test('a hung agent costs one timeout', async () => {
  const directory = await mkdtemp(join(tmpdir(), 'dsf-'));
  const path = join(directory, 'a.sock');
  const open = new Set();
  const server = net.createServer((socket) => open.add(socket));
  await new Promise((resolve) => server.listen(path, resolve));
  try {
    const client = new DsfClient({ socketPath: path, timeoutMs: 100 });
    const start = Date.now();
    for (let i = 0; i < 20; i++) assert.equal(await client.health(), null);
    assert.ok(Date.now() - start < 1000);
  } finally {
    open.forEach((socket) => socket.destroy());
    server.close();
    await rm(directory, { recursive: true, force: true });
  }
});

test('ordinary values are never sent', async () => {
  const client = new DsfClient({ socketPath: '/nonexistent/agent.sock' });
  for (const value of ['hunter2', '', undefined, 42]) assert.equal(await client.checkCanary(value), false);
  assert.equal(client.lastError, null, 'no connection was attempted');
});

test('actor references are stable and opaque', () => {
  const ref = DsfClient.actorRef('session-42', 'key');
  assert.equal(ref, DsfClient.actorRef('session-42', 'key'));
  assert.notEqual(ref, DsfClient.actorRef('session-42', 'other'));
  assert.match(ref, /^actor_[0-9a-f]{32}$/);
});
