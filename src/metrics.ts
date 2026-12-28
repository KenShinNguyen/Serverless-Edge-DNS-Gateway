// One bounded ring per isolate. No names, addresses, request IDs or URLs.
export const LATENCY_MS = [0, 1, 2, 4, 8, 12, 16, 20, 25, 32, 40, 50, 64, 80, 100, 125,
  150, 200, 250, 300, 400, 500, 750, 1000, 1500, 2000, 3000, 4500];
const MINUTE = 60_000;
const CAPACITY = 60;

export interface Observation {
  block?: 'domain' | 'private' | 'type';
  gatewayErrors?: number;
  failOpen?: boolean;
  servfail?: boolean;
}

function counters() {
  return { queries: 0, blocked: 0, domain: 0, private: 0, type: 0,
    gateway_errors: 0, fail_open: 0, servfail: 0, duration_ms: 0 };
}

function bucket(minute: number) {
  return { minute, counts: counters(), histogram: new Uint32Array(LATENCY_MS.length + 1) };
}

export class DnsMetrics {
  private readonly slots = new Array<ReturnType<typeof bucket> | undefined>(CAPACITY);
  private firstQuery: number | null = null;

  record(event: Observation, start: number, now: number, analytics?: AnalyticsEngineDataset) {
    const minute = Math.floor(now / MINUTE);
    const id = minute % CAPACITY;
    let slot = this.slots[id];
    if (slot?.minute !== minute) this.slots[id] = slot = bucket(minute);
    this.firstQuery ??= minute * MINUTE;
    const duration = Math.max(0, now - start);
    const counts = slot.counts;
    counts.queries++;
    counts.duration_ms += duration;
    if (event.block) {
      counts.blocked++;
      counts[event.block]++;
    }
    counts.gateway_errors += event.gatewayErrors ?? 0;
    if (event.failOpen) counts.fail_open++;
    if (event.servfail) counts.servfail++;
    let bin = 0;
    while (bin < LATENCY_MS.length && duration > LATENCY_MS[bin]) bin++;
    slot.histogram[bin]++;

    // Optional cross-isolate counters. Keep a fixed schema, never attach request metadata.
    if (analytics) {
      try {
        analytics.writeDataPoint({
          doubles: [duration, Number(!!event.block), event.gatewayErrors ?? 0,
            Number(!!event.failOpen), Number(!!event.servfail)]
        });
      } catch { /* Telemetry must not interrupt DNS. */ }
    }
  }

  snapshot(minutes: 15 | 60, now: number) {
    const end = Math.floor(now / MINUTE);
    const totals = counters();
    const keys = Object.keys(totals) as Array<keyof typeof totals>;
    const histogram = new Float64Array(LATENCY_MS.length + 1);
    const series = [];
    for (let minute = end - minutes + 1; minute <= end; minute++) {
      const slot = this.slots[minute % CAPACITY];
      const point = slot?.minute === minute ? slot : undefined;
      if (point) {
        for (const key of keys) totals[key] += point.counts[key];
        for (let i = 0; i < histogram.length; i++) histogram[i] += point.histogram[i];
      }
      series.push({ time: minute * MINUTE, queries: point?.counts.queries ?? 0, blocked: point?.counts.blocked ?? 0 });
    }
    // Nearest rank across all queries, not an average of minute percentiles.
    function percentile(p: number) {
      if (!totals.queries) return null;
      let remaining = Math.ceil(totals.queries * p);
      for (let i = 0; i < LATENCY_MS.length; i++) {
        remaining -= histogram[i];
        if (remaining <= 0) return LATENCY_MS[i];
      }
      return '>4500';
    }
    return {
      scope: 'isolate', minutes, as_of: now, first_query: this.firstQuery, totals, series,
      latency_ms: { mean: totals.queries ? totals.duration_ms / totals.queries : null,
        p50_upper: percentile(0.5), p95_upper: percentile(0.95) }
    };
  }
}
