// Per-isolate state. No query data, timers, or promises shared between requests.
const FAILURE_THRESHOLD = 3;
const FAILURE_WINDOW_MS = 30_000;
const COOLDOWN_MS = 10_000;

export class GatewayCircuit {
  private failures: number[] = [];
  private retryAt = 0;
  private probeUntil = 0;
  private generation = 0;
  private skipped = 0;

  private state(now: number) {
    if (this.retryAt === 0) return 'closed';
    if (now < this.retryAt) return 'open';
    return 'half_open';
  }

  private recentFailures(now: number) {
    return this.retryAt ? this.failures : this.failures.filter(at => now - at < FAILURE_WINDOW_MS);
  }

  public health() {
    const now = Date.now();
    return {
      state: this.state(now),
      failures: this.recentFailures(now).length,
      skipped: this.skipped,
      retry_after_ms: Math.max(0, this.retryAt - now, this.probeUntil - now)
    };
  }

  // A request can be cancelled without completing its probe. Expire that lease
  // and ignore completions from previous generations after a state change.
  public acquire(timeoutMs: number): number | null {
    const now = Date.now();
    if (now < this.retryAt || now < this.probeUntil) {
      this.skipped++;
      return null;
    }
    if (this.retryAt) {
      this.probeUntil = now + timeoutMs;
      this.generation++;
    }
    return this.generation;
  }

  public finish(ticket: number, unavailable: boolean) {
    if (ticket !== this.generation) return;
    this.probeUntil = 0;
    if (!unavailable) {
      if (this.retryAt) this.generation++;
      this.failures.length = 0;
      this.retryAt = 0;
      return;
    }
    const now = Date.now();
    if (!this.retryAt) {
      this.failures = this.recentFailures(now);
      this.failures.push(now);
    }
    if (this.failures.length >= FAILURE_THRESHOLD) {
      this.retryAt = now + COOLDOWN_MS;
      this.generation++;
    }
  }
}
