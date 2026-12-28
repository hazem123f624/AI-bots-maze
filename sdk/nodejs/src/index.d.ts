export type Action = 'discovered' | 'metadata_accessed' | 'accessed' | 'opened' | 'read' | 'modified' | 'deleted';

export type Kind = 'credential' | 'environment' | 'database' | 'cloud' | 'archive' | 'configuration' | 'notice';

export type Severity = 'info' | 'low' | 'medium' | 'high' | 'critical';

export interface Options {
  /** The agent's integration socket. */
  socketPath: string;
  /** Names this application in events: a-z, 0-9 and hyphens. */
  integration?: string;
  timeoutMs?: number;
  cooldownMs?: number;
  /** Receives one message per outage, never values. */
  logger?: (message: string) => void;
  processName?: string;
}

export class DsfClient {
  constructor(options: Options);
  /** Why the last call failed, or null. */
  lastError: string | null;
  static actorRef(value: string, key: string): string;
  health(): Promise<Record<string, unknown> | null>;
  registerResource(kind: Kind, name: string): Promise<string | null>;
  interaction(resourceId: string, action: Action, options?: { actorRef?: string }): Promise<boolean>;
  event(type: string, severity: Severity, options?: {
    resourceId?: string;
    metadata?: Record<string, string | number | boolean | null>;
    actorRef?: string;
  }): Promise<boolean>;
  checkCanary(value: unknown, options?: { used?: boolean; actorRef?: string }): Promise<boolean>;
  readDecoy(path: string, resourceId: string, options?: { actorRef?: string }): Promise<Buffer | null>;
}
