// Adapter for the DSF Local Agent. It has no dependencies.
//
// Monitoring must never break the application, so no method rejects because the
// agent is missing, slow or failing: they resolve to false or null. After a
// transport failure the agent is left alone for a cooldown.
import { createHmac, randomBytes } from 'node:crypto';
import { readFile } from 'node:fs/promises';
import http from 'node:http';

const CANARY_PREFIX = 'DSF_SYNTHETIC_';
const MAX_RESPONSE = 256 * 1024;

export class DsfClient {
  #socketPath; #integration; #timeoutMs; #cooldownMs; #logger; #process;
  #unavailableUntil = 0;
  #identity = null;
  lastError = null;

  constructor({ socketPath, integration = 'node-app', timeoutMs = 300, cooldownMs = 5000, logger, processName } = {}) {
    if (!socketPath) throw new TypeError('socketPath is required');
    this.#socketPath = socketPath;
    this.#integration = integration;
    this.#timeoutMs = timeoutMs;
    this.#cooldownMs = cooldownMs;
    this.#logger = logger;
    this.#process = processName;
  }

  /** An opaque, keyed reference to one actor, for example from a session ID. */
  static actorRef(value, key) {
    return 'actor_' + createHmac('sha256', key).update(String(value)).digest('hex').slice(0, 32);
  }

  async health() {
    const { status, body } = await this.#request('GET', '/v1/health');
    return status === 200 ? body : null;
  }

  /** Declares something of this application as a decoy. Safe to repeat. */
  async registerResource(kind, name) {
    const { status, body } = await this.#request('POST', '/v1/resources', { kind, name });
    return status === 200 && typeof body.resource_id === 'string' ? body.resource_id : null;
  }

  /** Reports something that happened to a registered decoy. */
  async interaction(resourceId, action, { actorRef } = {}) {
    const { status } = await this.#request('POST', '/v1/interactions',
      { resource_id: resourceId, action, source: this.#source(actorRef) });
    return status === 200;
  }

  /** Sends an event the agent cannot derive itself. No secrets in metadata. */
  async event(type, severity, { resourceId, metadata, actorRef } = {}) {
    const identity = await this.#whoAmI();
    if (!identity) return false;
    const event = {
      event_id: 'evt_' + randomBytes(16).toString('hex'),
      schema_version: '1.0',
      ...identity,
      event_type: type,
      severity,
      timestamp: new Date().toISOString(),
      source: this.#source(actorRef),
      ...(resourceId ? { resource_id: resourceId } : {}),
      ...(metadata ? { metadata } : {}),
    };
    const { status, body } = await this.#request('POST', '/v1/events', { events: [event] });
    const result = body.results?.[0]?.status;
    if (status === 200 && result !== 'accepted') this.lastError = `event ${result ?? 'refused'}`;
    return status === 200 && result === 'accepted';
  }

  /**
   * Checks a value somebody submitted. Only values that look like DSF canaries
   * leave the application. A match never means access should be granted.
   */
  async checkCanary(value, { used = false, actorRef } = {}) {
    if (typeof value !== 'string') return false;
    const trimmed = value.trim();
    if (!trimmed.startsWith(CANARY_PREFIX) || trimmed.length > 128) return false;
    const { status, body } = await this.#request('POST', '/v1/canaries/check',
      { value: trimmed, used, source: this.#source(actorRef) });
    return status === 200 && body.match === true;
  }

  /** Returns a decoy's content to serve it, reporting that it was read. */
  async readDecoy(path, resourceId, options) {
    let content;
    try {
      content = await readFile(path);
    } catch {
      this.lastError = 'decoy not readable';
      return null;
    }
    await this.interaction(resourceId, 'opened', options);
    await this.interaction(resourceId, 'read', options);
    return content;
  }

  async #whoAmI() {
    if (!this.#identity) {
      const health = await this.health();
      if (typeof health?.project_id === 'string' && typeof health?.agent_id === 'string') {
        this.#identity = { project_id: health.project_id, agent_id: health.agent_id };
      }
    }
    return this.#identity;
  }

  #source(actorRef) {
    return {
      integration: this.#integration,
      ...(this.#process ? { process: this.#process } : {}),
      ...(actorRef ? { actor_ref: actorRef } : {}),
    };
  }

  /** Resolves to status 0 when the agent was not reached. */
  #request(method, path, payload) {
    const none = { status: 0, body: {} };
    if (Date.now() < this.#unavailableUntil) return Promise.resolve(none);
    let data;
    try {
      data = payload === undefined ? undefined : Buffer.from(JSON.stringify(payload));
    } catch {
      this.lastError = 'value cannot be encoded as JSON';
      return Promise.resolve(none);
    }
    return new Promise((resolve) => {
      const fail = (reason) => {
        // Only the first failure of an outage is logged.
        if (Date.now() >= this.#unavailableUntil) {
          this.#unavailableUntil = Date.now() + this.#cooldownMs;
          try { this.#logger?.(`DSF: ${reason}`); } catch { /* a broken logger must not break the caller */ }
        }
        this.lastError = reason;
        resolve(none);
      };
      let request;
      try {
        request = http.request({
          socketPath: this.#socketPath, method, path,
          headers: { host: 'agent', 'content-type': 'application/json', 'content-length': data?.length ?? 0 },
          signal: AbortSignal.timeout(this.#timeoutMs),
        }, (response) => {
          const chunks = [];
          let size = 0;
          response.on('data', (chunk) => {
            size += chunk.length;
            if (size > MAX_RESPONSE) request.destroy(new Error('too large'));
            else chunks.push(chunk);
          });
          response.on('error', () => fail('agent not reachable'));
          response.on('end', () => {
            try {
              const body = JSON.parse(Buffer.concat(chunks).toString('utf8'));
              if (body === null || typeof body !== 'object') throw new Error('not an object');
              this.lastError = response.statusCode < 300 ? null : `agent answered ${response.statusCode}`;
              resolve({ status: response.statusCode, body });
            } catch {
              fail('unexpected answer from agent');
            }
          });
        });
      } catch {
        fail('agent not reachable');
        return;
      }
      request.on('error', () => fail('agent not reachable'));
      request.end(data);
    });
  }
}
