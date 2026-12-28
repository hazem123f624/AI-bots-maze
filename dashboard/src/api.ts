// The server's API, described in docs/api/openapi.json.

export type Priority = 'low' | 'medium' | 'high' | 'critical';
export type Status = 'open' | 'acknowledged' | 'investigating' | 'resolved' | 'false_positive';
export type Role = 'viewer' | 'analyst' | 'admin' | 'owner';
export type Channel = 'dashboard' | 'email' | 'slack' | 'discord' | 'webhook';

export interface User { id: string; email: string; role: Role; organization: string; disabled_at?: string; created_at: string }
export interface Project { id: string; name: string; retention_days: number; created_at: string }
export interface Agent {
  id: string; name: string; version: string; created_at: string; last_seen_at: string | null; revoked_at?: string;
  online: boolean;
  health: null | {
    status?: string; problems?: string[];
    queue?: { pending?: number };
    monitoring?: { mechanism?: string };
  };
}
export interface SecurityEvent {
  event_id: string; agent_id: string; event_type: string; severity: string; resource_id?: string;
  resource_kind?: string; actor_ref?: string; integration: string; observed_at: string; ingested_at: string;
  event: unknown;
}
export interface Contribution { indicator: string; points: number; explanation: string; event_ids: string[] }
export interface Incident {
  id: string; project_id: string; group_key: string; title: string; status: Status; priority: Priority;
  score: number; first_event_at: string; last_event_at: string;
  assessment: { contributions: Contribution[]; rules?: string[]; grouped_by: string };
}
export interface Decoy { agent_id: string; resource_id: string; set_id?: string; kind: string; name: string; status: string; updated_at: string }
export interface Canary { agent_id: string; id: string; set_id?: string; resource_id?: string; type: string; status: string; updated_at: string }
export interface Rule { id: string; name: string; channel: Channel; min_priority: Priority; enabled: boolean; destination?: string; signed: boolean }
export interface Notification {
  id: string; incident_id: string; rule_name: string; title: string; channel: Channel; priority: Priority;
  status: 'pending' | 'sent' | 'failed'; attempts: number; last_error?: string; created_at: string;
  acknowledged_at?: string; acknowledged_by?: string;
}
export interface AuditEntry { id: number; actor: string; action: string; target?: string; ip?: string; created_at: string }
export interface Count { name: string; count: number }
export interface Overview {
  projects: number; agents: number; agents_online: number; events_24h: number;
  event_types_24h: Count[]; open_incidents_by_priority: Count[]; recent_incidents: Incident[];
}
export interface Page<T> { items: T[]; next_cursor?: string }
export interface System { version: string; event_schema_version: string; session_hours: number }

export class APIError extends Error {
  constructor(readonly status: number, message: string) {
    super(message);
  }
}

let onSignedOut = () => {};
/** Called when a request finds there is no session any more. */
export function whenSignedOut(f: () => void) {
  onSignedOut = f;
}

export async function api<T>(method: string, path: string, body?: unknown): Promise<T> {
  const response = await fetch('/api/v1' + path, {
    method,
    credentials: 'same-origin',
    // The header proves to the server that this page, not another site, asks.
    headers: { 'X-DSF-CSRF': '1', ...(body === undefined ? {} : { 'Content-Type': 'application/json' }) },
    body: body === undefined ? undefined : JSON.stringify(body),
  });
  const data = await response.json().catch(() => null);
  if (!response.ok) {
    if (response.status === 401 && path !== '/auth/login') onSignedOut();
    throw new APIError(response.status, data?.error?.message ?? `request failed (${response.status})`);
  }
  return data as T;
}

/** Builds a query string from the values that are set. */
export function query(values: Record<string, string | undefined>): string {
  const params = new URLSearchParams();
  for (const [key, value] of Object.entries(values)) if (value) params.set(key, value);
  const text = params.toString();
  return text ? '?' + text : '';
}

export const allows = (role: Role, needed: Role) => {
  const order: Role[] = ['viewer', 'analyst', 'admin', 'owner'];
  return order.indexOf(role) >= order.indexOf(needed);
};
