import crypto from 'node:crypto';
import express from 'express';
import {
  clearAuthCookies,
  hashToken,
  setAuthCookies,
  signAccessToken,
  signRefreshToken,
  verifyRefreshToken,
} from '../crypto/tokens.js';
import { enforceSameOrigin } from '../middleware/auth.js';
import { createRateLimiter, loginKeyGenerator } from '../middleware/rateLimiter.js';

export function createAuthRouter({ config, userStore, tokenStore, rateLimiterStore }) {
  const router = express.Router();

  const loginIpLimiter = createRateLimiter({
    store: rateLimiterStore,
    windowMs: config.rateLimit.login.windowMs,
    maxRequests: config.rateLimit.login.maxRequests,
    scope: 'auth:login:ip',
    message: 'Too many login attempts from this IP. Please slow down.',
  });

  const loginAccountLimiter = createRateLimiter({
    store: rateLimiterStore,
    windowMs: config.rateLimit.login.windowMs,
    maxRequests: config.rateLimit.login.maxRequests,
    scope: 'auth:login:acct',
    keyGenerator: loginKeyGenerator,
    message: 'Too many login attempts for this account. Please try again later.',
  });

  const refreshLimiter = createRateLimiter({
    store: rateLimiterStore,
    windowMs: config.rateLimit.refresh.windowMs,
    maxRequests: config.rateLimit.refresh.maxRequests,
    scope: 'auth:refresh',
    message: 'Too many token refresh attempts.',
  });

  /**
   * POST /auth/login
   * Verifies credentials, creates a refresh token family, signs HS256 JWTs,
   * and sets them exclusively inside HttpOnly, Secure, SameSite=Lax cookies.
   */
  router.post('/login', enforceSameOrigin, loginIpLimiter, loginAccountLimiter, (req, res) => {
    const { username, password } = req.body ?? {};
    if (typeof username !== 'string' || typeof password !== 'string' || !username.trim() || !password) {
      return res.status(400).json({
        error: 'INVALID_INPUT',
        message: 'Both username and password are required.',
      });
    }

    const user = userStore.authenticate(username, password);
    if (!user) {
      return res.status(401).json({
        error: 'INVALID_CREDENTIALS',
        message: 'Invalid username or password.',
      });
    }

    const familyId = crypto.randomUUID();
    const access = signAccessToken(user, familyId, config);
    const refresh = signRefreshToken(user, familyId, config);

    tokenStore.createFamily({
      familyId,
      userId: user.id,
      tokenHash: hashToken(refresh.token),
      expiresAt: Date.now() + config.jwt.refreshTtlSeconds * 1000,
    });

    setAuthCookies(
      res,
      { accessToken: access.token, refreshToken: refresh.token },
      config,
    );

    return res.status(200).json({
      message: 'Authenticated via HttpOnly, Secure, SameSite=Lax cookies.',
      user,
      session: {
        familyId,
        accessJti: access.jti,
        accessExpiresInSeconds: config.jwt.accessTtlSeconds,
        refreshExpiresInSeconds: config.jwt.refreshTtlSeconds,
      },
    });
  });

  /**
   * POST /auth/refresh
   * Validates the HttpOnly refresh cookie, rotates the refresh token,
   * and revokes the entire token family if token reuse is detected.
   */
  router.post('/refresh', enforceSameOrigin, refreshLimiter, (req, res) => {
    const rawRefresh = req.cookies?.[config.cookies.refreshName];
    if (!rawRefresh) {
      return res.status(401).json({
        error: 'MISSING_REFRESH_TOKEN',
        message: 'Refresh token cookie is missing.',
      });
    }

    let decoded;
    try {
      decoded = verifyRefreshToken(rawRefresh, config);
    } catch (err) {
      clearAuthCookies(res, config);
      return res.status(401).json({
        error: err.name === 'TokenExpiredError' ? 'REFRESH_TOKEN_EXPIRED' : 'INVALID_REFRESH_TOKEN',
        message: 'Refresh token is invalid or expired.',
      });
    }

    const user = userStore.findPublicById(decoded.sub);
    if (!user) {
      tokenStore.revokeFamily(decoded.fid);
      clearAuthCookies(res, config);
      return res.status(401).json({
        error: 'USER_NOT_FOUND',
        message: 'Account associated with token no longer exists.',
      });
    }

    const nextAccess = signAccessToken(user, decoded.fid, config);
    const nextRefresh = signRefreshToken(user, decoded.fid, config);
    const rotation = tokenStore.rotateToken({
      familyId: decoded.fid,
      presentedTokenHash: hashToken(rawRefresh),
      newTokenHash: hashToken(nextRefresh.token),
      newExpiresAt: Date.now() + config.jwt.refreshTtlSeconds * 1000,
    });

    if (!rotation.ok) {
      clearAuthCookies(res, config);
      const isReuse = rotation.reason === 'TOKEN_REUSE_DETECTED';
      return res.status(401).json({
        error: rotation.reason,
        message: isReuse
          ? 'Refresh token reuse detected! Entire session family has been revoked.'
          : 'Refresh session is no longer active. Please log in again.',
      });
    }

    setAuthCookies(
      res,
      { accessToken: nextAccess.token, refreshToken: nextRefresh.token },
      config,
    );

    return res.status(200).json({
      message: 'Tokens rotated successfully.',
      session: {
        familyId: decoded.fid,
        accessJti: nextAccess.jti,
        refreshJti: nextRefresh.jti,
        accessExpiresInSeconds: config.jwt.accessTtlSeconds,
      },
    });
  });

  /**
   * POST /auth/logout
   * Revokes the current refresh token family and clears auth cookies.
   */
  router.post('/logout', enforceSameOrigin, (req, res) => {
    const rawRefresh = req.cookies?.[config.cookies.refreshName];
    if (rawRefresh) {
      try {
        const decoded = verifyRefreshToken(rawRefresh, config);
        tokenStore.revokeFamily(decoded.fid);
      } catch {
        // Ignore invalid/expired token on logout; still clear cookies below.
      }
    }

    clearAuthCookies(res, config);
    return res.status(200).json({
      message: 'Logged out and session revoked.',
    });
  });

  return router;
}
