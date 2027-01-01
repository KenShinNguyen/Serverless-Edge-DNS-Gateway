// What one isolate remembers between requests. Everything mutable lives here, so
// a request handler receives it explicitly instead of reaching for globals.
import type { Config, Env } from './config.ts';
import { gatewayPlan, type GatewayEnv } from './gateway-mode.ts';
import type { GatewayCircuit } from './gateway-circuit.ts';
import { GlobalMetrics } from './global-metrics.ts';
import { DnsMetrics, type Observation } from './metrics.ts';
import { RepeatCounter } from './repeats.ts';
import { RuleSnapshotManager } from './rules-engine.ts';

export class IsolateState {
  readonly metrics = new DnsMetrics();
  readonly globalMetrics = new GlobalMetrics();
  readonly repeats = new RepeatCounter();
  readonly rules = new RuleSnapshotManager();
  private plan?: ReturnType<typeof gatewayPlan>;

  gateway(env: GatewayEnv) {
    const cached = this.plan;
    if (cached && cached.primary === env.UPSTREAM_PRIMARY && cached.fallback === env.UPSTREAM_FALLBACK &&
        cached.enabled === env.GATEWAY_FAIL_OPEN && cached.profile === env.GATEWAY_FAIL_OPEN_UPSTREAM) return cached;
    this.plan = gatewayPlan(env);
    return this.plan;
  }

  // One circuit per Gateway origin.
  readonly circuits = new Map<string, GatewayCircuit>();
  // Lần thất bại gần nhất của đường Gateway, phơi ra ở /debug. Chỉ giữ một bản
  // ghi: mục đích là chẩn đoán cấu hình, không phải nhật ký. Không chứa truy vấn
  // của người dùng, và location luôn được che bằng maskUpstream.
  lastGatewayFailure: { location: string; error: string; name: string; at: string } | null = null;
  // Số truy vấn đã được phục vụ qua đường fail-open trong isolate này.
  gatewayFailOpenCount = 0;
  lastNextDnsFailure: { error: string; at: string } | null = null;
}

export interface RequestContext extends Observation {
  env: Env;
  config: Config;
  state: IsolateState;
  waitUntil(promise: Promise<unknown>): void;
  // Set when a query sent to Gateway early turned out to be answered locally.
  discarded?: boolean;
}
