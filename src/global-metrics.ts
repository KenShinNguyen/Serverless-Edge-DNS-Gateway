import type { Env } from './config.ts';

// Keep the dataset, origin and SQL fixed. The viewer can only select a window.
// Account Analytics Read is separate from both the dashboard token and the
// deployment credential. A device-only installation cannot query the account.
export function globalMetricsEnabled(env: Env): boolean {
  return !!env.DOH_ACCESS_TOKEN && !!env.DOH_TOKEN && env.DOH_ACCESS_TOKEN !== env.DOH_TOKEN &&
    !!env.DNS_ANALYTICS && !!env.DNS_ANALYTICS_READ_TOKEN &&
    /^[a-fA-F0-9]{32}$/.test(env.DNS_ANALYTICS_ACCOUNT_ID ?? '');
}

type Row = Record<string, unknown>;

async function query(env: Env, sql: string): Promise<Row[]> {
  const endpoint = 'https://api.cloudflare.com/client/v4/accounts/' + env.DNS_ANALYTICS_ACCOUNT_ID + '/analytics_engine/sql';
  const result = await fetch(endpoint, {
    method: 'POST', redirect: 'manual', signal: AbortSignal.timeout(4000),
    headers: { Authorization: 'Bearer ' + env.DNS_ANALYTICS_READ_TOKEN, 'Content-Type': 'text/plain' },
    body: sql + ' FORMAT JSON'
  });
  if (!result.ok) throw new Error('Analytics unavailable');
  const { data } = await result.json<{ data: Row[] }>();
  if (!Array.isArray(data)) throw new Error('Missing dataset');
  return data;
}

// Analytics Engine may encode integer aggregates as decimal strings.
function metric(value: unknown): number {
  if (typeof value !== 'number' && !(typeof value === 'string' && /^\d+(\.\d+)?$/.test(value))) {
    throw new Error('Invalid metric');
  }
  const n = Number(value);
  if (!Number.isFinite(n) || n < 0) throw new Error('Invalid metric');
  return n;
}

async function readWindow(env: Env, minutes: 15 | 60, end: number) {
  const start = end - minutes * 60;
  const range = `FROM edge_dns_metrics WHERE timestamp >= toDateTime(${start}) AND timestamp < toDateTime(${end})`;
  const rows = await query(env, `SELECT
    toUnixTimestamp(toStartOfInterval(timestamp, INTERVAL '1' MINUTE)) AS bucket,
    SUM(_sample_interval) AS queries,
    SUM(_sample_interval * double1) AS duration_ms,
    SUM(_sample_interval * double2) AS blocked,
    SUM(_sample_interval * double3) AS gateway_errors,
    SUM(_sample_interval * double4) AS fail_open,
    SUM(_sample_interval * double5) AS servfail
    ${range} GROUP BY bucket ORDER BY bucket`);
  const series = Array.from({ length: minutes }, (_, i) => ({
    time: (start + 60 * i) * 1000, queries: 0, blocked: 0
  }));
  const totals = { queries: 0, blocked: 0, duration_ms: 0, gateway_errors: 0, fail_open: 0, servfail: 0 };
  const fields = Object.keys(totals) as Array<keyof typeof totals>;
  for (const row of rows) {
    const point = series[(metric(row.bucket) - start) / 60];
    if (!point || point.queries) throw new Error('Invalid time bucket');
    point.queries = metric(row.queries);
    point.blocked = metric(row.blocked);
    if (!point.queries || point.blocked > point.queries) throw new Error('Invalid counts');
    for (const field of fields) totals[field] += metric(row[field]);
  }

  // Calculate quantiles across the entire interval, never average per-minute percentiles.
  let latency = null;
  if (totals.queries) {
    const [row] = await query(env, `SELECT quantileExactWeighted(0.5)(double1, _sample_interval) AS p50,
      quantileExactWeighted(0.95)(double1, _sample_interval) AS p95 ${range}`);
    latency = { mean: totals.duration_ms / totals.queries, p50: metric(row.p50), p95: metric(row.p95) };
  }
  return { scope: 'global', minutes, as_of: end * 1000, series, totals, latency_ms: latency };
}

// Only cache completed reports, for the same binding and last complete minute.
// Never share request-bound promises between Workers requests.
export class GlobalMetrics {
  private readonly reports = new Map<number, { account: string | undefined; data: Awaited<ReturnType<typeof readWindow>> }>();

  async snapshot(env: Env, minutes: 15 | 60, now: number) {
    const end = Math.floor(now / 60000) * 60;
    const account = env.DNS_ANALYTICS_ACCOUNT_ID;
    const saved = this.reports.get(minutes);
    if (saved && saved.account === account && saved.data.as_of === end * 1000) return saved.data;
    const data = await readWindow(env, minutes, end);
    this.reports.set(minutes, { account, data });
    return data;
  }
}
