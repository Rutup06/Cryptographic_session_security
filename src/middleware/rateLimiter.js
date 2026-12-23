/**
 * Express Sliding-Window Rate Limiting Middleware.
 * Sets standard rate-limit headers on every response:
 *   - X-RateLimit-Limit
 *   - X-RateLimit-Remaining
 *   - X-RateLimit-Reset
 * And returns HTTP 429 Too Many Requests with Retry-After when exceeded.
 */
export function createRateLimiter({
  store,
  windowMs,
  maxRequests,
  scope = 'default',
  keyGenerator = defaultIpKeyGenerator,
  message = 'Too many requests, please try again later.',
}) {
  return async function rateLimitMiddleware(req, res, next) {
    try {
      const clientKey = keyGenerator(req);
      const bucketKey = `${scope}:${clientKey}`;
      const result = await store.consume(bucketKey, { windowMs, maxRequests });

      res.setHeader('X-RateLimit-Limit', String(result.limit));
      res.setHeader('X-RateLimit-Remaining', String(result.remaining));
      res.setHeader('X-RateLimit-Reset', String(result.resetEpochSeconds));

      if (!result.allowed) {
        res.setHeader('Retry-After', String(result.retryAfterSeconds));
        return res.status(429).json({
          error: 'RATE_LIMIT_EXCEEDED',
          message,
          limit: result.limit,
          remaining: 0,
          retryAfterSeconds: result.retryAfterSeconds,
        });
      }

      return next();
    } catch (err) {
      return next(err);
    }
  };
}

export function defaultIpKeyGenerator(req) {
  const ip = req.ip || req.socket?.remoteAddress || 'unknown';
  return String(ip);
}

/**
 * Composite key generator for login routes: limits bursts per IP + normalized username
 * so an attacker cannot target a single account from one IP or spray silently.
 */
export function loginKeyGenerator(req) {
  const ip = defaultIpKeyGenerator(req);
  const username =
    typeof req.body?.username === 'string'
      ? req.body.username.trim().toLowerCase().slice(0, 64)
      : 'anonymous';
  return `${ip}:${username}`;
}
