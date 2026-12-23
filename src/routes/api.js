import express from 'express';
import { createRateLimiter } from '../middleware/rateLimiter.js';

export function createApiRouter({ config, userStore, authenticate, rateLimiterStore }) {
  const router = express.Router();

  const idLookupLimiter = createRateLimiter({
    store: rateLimiterStore,
    windowMs: config.rateLimit.idLookup.windowMs,
    maxRequests: config.rateLimit.idLookup.maxRequests,
    scope: 'api:user-id-lookup',
    message: 'Suspicious ID lookup burst detected. Rate limit exceeded.',
  });

  /**
   * GET /api/profile
   * Protected endpoint returning the authenticated user's profile without touching localStorage.
   */
  router.get('/profile', authenticate, (req, res) => {
    const profile = userStore.findPublicById(req.user.id);
    if (!profile) {
      return res.status(404).json({
        error: 'PROFILE_NOT_FOUND',
        message: 'User profile not found.',
      });
    }

    return res.status(200).json({
      profile,
      tokenMeta: {
        jti: req.user.jti,
        familyId: req.user.familyId,
        issuedAt: req.user.iat,
        expiresAt: req.user.exp,
      },
    });
  });

  /**
   * GET /api/users/:id
   * Protected + strictly rate-limited endpoint demonstrating protection against
   * automated brute-force ID guessing / enumeration.
   * Note: Rate limiter executes BEFORE lookup/authorization so automated ID scanning
   * is throttled regardless of whether guessed IDs exist.
   */
  router.get('/users/:id', idLookupLimiter, authenticate, (req, res) => {
    const requestedId = String(req.params.id);

    // Authorization check: only admins can inspect other user IDs
    if (req.user.role !== 'admin' && req.user.id !== requestedId) {
      return res.status(403).json({
        error: 'FORBIDDEN',
        message: 'You are not authorized to access another user profile.',
      });
    }

    const user = userStore.findPublicById(requestedId);
    if (!user) {
      return res.status(404).json({
        error: 'USER_NOT_FOUND',
        message: 'User not found.',
      });
    }

    return res.status(200).json({ user });
  });

  return router;
}
