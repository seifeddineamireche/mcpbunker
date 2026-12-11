import { appendFileSync, mkdirSync } from 'node:fs';
import { randomUUID } from 'node:crypto';
import { dirname } from 'node:path';
import type { AuditEvent, PolicyAction } from '../types.js';

export class AuditLogger {
  private readonly events: AuditEvent[] = [];
  private readonly maxEvents: number;
  private readonly logFile?: string;
  private readonly listeners: Array<(event: AuditEvent) => void> = [];

  constructor(options: { logFile?: string; maxMemoryEvents?: number } = {}) {
    this.logFile = options.logFile;
    this.maxEvents = options.maxMemoryEvents ?? 500;
    if (this.logFile) {
      try {
        mkdirSync(dirname(this.logFile), { recursive: true });
      } catch {
        // Expected: parent dir may already exist or fail on first write
      }
    }
  }

  public record(input: {
    type: AuditEvent['type'];
    action: PolicyAction;
    server?: string;
    tool?: string;
    ruleId?: string;
    reason?: string;
    durationMs?: number;
    metadata?: Record<string, unknown>;
  }): AuditEvent {
    const event: AuditEvent = {
      id: randomUUID(),
      timestamp: new Date().toISOString(),
      ...input,
    };

    this.events.push(event);
    if (this.events.length > this.maxEvents) {
      this.events.shift();
    }

    if (this.logFile) {
      try {
        appendFileSync(this.logFile, `${JSON.stringify(event)}\n`, 'utf8');
      } catch {
        // Expected: audit disk write error must not crash live stdio proxy
      }
    }

    for (const fn of this.listeners) {
      try {
        fn(event);
      } catch {
        // Expected: listener errors must not disrupt proxy traffic
      }
    }

    return event;
  }

  public getRecent(limit = 100): AuditEvent[] {
    const count = Math.max(0, Math.min(limit, this.events.length));
    return this.events.slice(this.events.length - count).reverse();
  }

  public onEvent(listener: (event: AuditEvent) => void): () => void {
    this.listeners.push(listener);
    return () => {
      const idx = this.listeners.indexOf(listener);
      if (idx !== -1) this.listeners.splice(idx, 1);
    };
  }
}
