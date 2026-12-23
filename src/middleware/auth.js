import { verifyAccessToken } from '../crypto/tokens.js';

/**
 * Express middleware that authenticates requests exclusively from the
 * HttpOnly signed JWT cookie (never from query parameters or Authorization headers
 * sourced from localStorage).
 */
export function createAuthMiddleware({ config, tokenStore }) {
  return function authenticate(req, res, next) {
    const token = req.cookies?.[config.cookies.accessName];

    if (!token) {
      return res.status(401).json({
        error: 'UNAUTHORIZED',
        message: 'Authentication cookie is missing.',
      });
    }

    try {
      const payload = verifyAccessToken(token, config);

      // Ensure the parent session family has not been revoked (e.g., via logout or reuse detection)
      if (payload.fid && tokenStore && !tokenStore.isFamilyActive(payload.fid)) {
        return res.status(401).json({
          error: 'SESSION_REVOKED',
          message: 'Session has been revoked. Please log in again.',
        });
      }

      req.user = {
        id: payload.sub,
        username: payload.username,
        role: payload.role,
        familyId: payload.fid,
        jti: payload.jti,
        exp: payload.exp,
        iat: payload.iat,
      };

      return next();
    } catch (err) {
      if (err.name === 'TokenExpiredError') {
        return res.status(401).json({
          error: 'TOKEN_EXPIRED',
          message: 'Access token has expired. Use /auth/refresh to rotate.',
        });
      }

      return res.status(401).json({
        error: 'INVALID_TOKEN',
        message: 'Authentication token signature or claims are invalid.',
      });
    }
  };
}

/**
 * Defense-in-depth Same-Origin check for cookie-authenticated state-changing endpoints.
 * Complements SameSite=Lax by verifying Origin/Referer when present in browser requests.
 */
export function enforceSameOrigin(req, res, next) {
  const origin = req.get('origin');
  const host = req.get('host');

  if (origin && host) {
    try {
      const parsedOrigin = new URL(origin);
      if (parsedOrigin.host !== host) {
        return res.status(403).json({
          error: 'CSRF_ORIGIN_MISMATCH',
          message: 'Cross-origin state-changing request rejected.',
        });
      }
    } catch {
      return res.status(403).json({
        error: 'CSRF_INVALID_ORIGIN',
        message: 'Malformed Origin header.',
      });
    }
  }

  return next();
}
