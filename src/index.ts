// Worker entry point: routing and access tokens. Cloudflare Pages runs the same
// code through functions/[[path]].js.
import { loadConfig, type Config, type Env } from './config.ts';
import { handleDNSQuery } from './doh.ts';
import { hasBearerToken, tokenMatches } from './gateway-mode.ts';
import { handleAppleProfile, handleDebug, handleHealth, handleMetrics } from './routes.ts';
import { IsolateState, type RequestContext } from './state.ts';

const state = new IsolateState();
// Vars and secrets cannot change while an isolate lives, so read them once.
let config: Config | undefined;

const notFound = () => new Response('Not Found', { status: 404 });

async function handleRequest(request: Request, ctx: RequestContext): Promise<Response> {
  const { env, config } = ctx;
  const path = new URL(request.url).pathname;
  const segments = path.split('/').filter(Boolean);
  const route = segments[0] || '';

  const bearerToken = env.DOH_ACCESS_TOKEN || config.dohToken;
  const authorized = !bearerToken || hasBearerToken(request, bearerToken);
  if (path === '/metrics') return handleMetrics(request, ctx, !!bearerToken && authorized);
  if (path === '/health') return handleHealth(request, ctx, authorized);

  // Keep path-token clients working and accept Bearer on the canonical DoH route.
  if (path === '/dns-query' && bearerToken && authorized) return handleDNSQuery(request, ctx);

  // When DOH_TOKEN is set, every route must be /<route>/<token>.
  // Wrong or missing token → 404 (indistinguishable from unknown routes).
  if (config.dohToken) {
    if (segments.length !== 2 || !tokenMatches(segments[1], config.dohToken)) return notFound();
  } else if (segments.length > 1) {
    return notFound();
  }

  if (route === 'dns-query') return handleDNSQuery(request, ctx);
  if (route === 'debug' && config.debug) return handleDebug(ctx);
  if (route === 'apple') return handleAppleProfile(request, config);

  // Unknown route — return 404 (landing page served as static index.html)
  return notFound();
}

export default {
  async fetch(request: Request, env: Env, ctx: Pick<ExecutionContext, 'waitUntil'>): Promise<Response> {
    config ??= loadConfig(env);
    return handleRequest(request, { env, config, state, waitUntil: ctx.waitUntil.bind(ctx) });
  }
};
