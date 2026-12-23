import crypto from 'node:crypto';

/**
 * Central configuration for the secure authentication pipeline.
 * Secrets default to ephemeral cryptographically random bytes in dev/test
 * so no hardcoded weak secrets are ever used. In production, set
 * ACCESS_TOKEN_SECRET and REFRESH_TOKEN_SECRET via environment variables.
 */
export function createConfig(overrides = {}) {
  const isProduction = (overrides.nodeEnv ?? process.env.NODE_ENV) === 'production';

  // Use explicit env secrets if provided, otherwise generate strong 256-bit runtime secrets.
  const accessSecret =
    overrides.accessSecret ??
    process.env.ACCESS_TOKEN_SECRET ??
    crypto.randomBytes(32).toString('hex');

  const refreshSecret =
    overrides.refreshSecret ??
    process.env.REFRESH_TOKEN_SECRET ??
    crypto.randomBytes(32).toString('hex');

  // Note: When running local HTTP demos/tests, Secure cookies are still requested
  // when forceSecureCookies is true (default) OR when req.secure / production is active.
  // For curl/HTTP localhost tests, browsers allow Secure cookies on localhost, whereas
  // plain Node fetch over http://127.0.0.1 inspects Set-Cookie headers directly.
  const cookieSecure =
    overrides.cookieSecure ??
    (process.env.COOKIE_SECURE !== undefined
      ? process.env.COOKIE_SECURE === 'true'
      : true);

  return {
    port: Number(overrides.port ?? process.env.PORT ?? 3000),
    nodeEnv: overrides.nodeEnv ?? process.env.NODE_ENV ?? 'development',
    isProduction,
    jwt: {
      issuer: overrides.issuer ?? 'secure-auth-pipeline',
      audience: overrides.audience ?? 'secure-auth-clients',
      algorithm: 'HS256',
      accessSecret,
      refreshSecret,
      accessTtlSeconds: Number(overrides.accessTtlSeconds ?? 15 * 60), // 15 minutes
      refreshTtlSeconds: Number(overrides.refreshTtlSeconds ?? 7 * 24 * 60 * 60), // 7 days
    },
    cookies: {
      accessName: 'access_token',
      refreshName: 'refresh_token',
      httpOnly: true,
      secure: cookieSecure,
      sameSite: 'lax',
      accessPath: '/',
      refreshPath: '/auth',
    },
    rateLimit: {
      login: {
        windowMs: Number(overrides.loginWindowMs ?? 60_000), // 1 minute
        maxRequests: Number(overrides.loginMaxRequests ?? 5),
      },
      refresh: {
        windowMs: Number(overrides.refreshWindowMs ?? 60_000),
        maxRequests: Number(overrides.refreshMaxRequests ?? 10),
      },
      idLookup: {
        windowMs: Number(overrides.idLookupWindowMs ?? 60_000),
        maxRequests: Number(overrides.idLookupMaxRequests ?? 8),
      },
      general: {
        windowMs: Number(overrides.generalWindowMs ?? 60_000),
        maxRequests: Number(overrides.generalMaxRequests ?? 60),
      },
    },
    upstash: {
      url: overrides.upstashUrl ?? process.env.UPSTASH_REDIS_REST_URL ?? '',
      token: overrides.upstashToken ?? process.env.UPSTASH_REDIS_REST_TOKEN ?? '',
    },
  };
}
