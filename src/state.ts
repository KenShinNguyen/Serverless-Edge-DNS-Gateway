// What one isolate remembers between requests. Everything mutable lives here, so
// a request handler receives it explicitly instead of reaching for globals.
import type { Config, Env } from './config.ts';
import type { GatewayCircuit } from './gateway-circuit.ts';
import { DnsMetrics, type Observation } from './metrics.ts';
import { RuleSnapshotManager } from './rules-engine.ts';

export class IsolateState {
  readonly metrics = new DnsMetrics();
  readonly rules = new RuleSnapshotManager();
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
}
