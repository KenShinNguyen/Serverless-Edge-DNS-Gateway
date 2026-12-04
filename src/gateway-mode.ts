export function gatewayRequired(env: { GATEWAY_REQUIRED?: string } | undefined): boolean {
  return env?.GATEWAY_REQUIRED === 'true';
}

export function isGatewayLocation(value: string | undefined): value is string {
  if (!value) return false;
  try {
    const url = new URL(value);
    return url.protocol === 'https:' &&
      /^[a-z0-9-]+\.cloudflare-gateway\.com$/.test(url.hostname) &&
      url.pathname === '/dns-query' &&
      !url.port && !url.search && !url.hash && !url.username && !url.password;
  } catch {
    return false;
  }
}

export function hasBearerToken(
  request: Request,
  token: string,
  tokenMatches: (provided: string, expected: string) => boolean
): boolean {
  const authorization = request.headers.get('Authorization');
  return !!authorization?.startsWith('Bearer ') && tokenMatches(authorization.slice(7), token);
}
