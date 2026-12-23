import crypto from 'node:crypto';
import jwt from 'jsonwebtoken';

/**
 * Signs a short-lived HMAC-SHA256 (HS256) access JWT.
 * Only minimal non-sensitive claims are embedded (sub, role, username, fid).
 */
export function signAccessToken(user, familyId, config) {
  const jti = crypto.randomUUID();
  const payload = {
    username: user.username,
    role: user.role,
    fid: familyId,
    typ: 'access',
  };

  const token = jwt.sign(payload, config.jwt.accessSecret, {
    algorithm: config.jwt.algorithm, // HS256
    expiresIn: config.jwt.accessTtlSeconds,
    issuer: config.jwt.issuer,
    audience: config.jwt.audience,
    subject: String(user.id),
    jwtid: jti,
  });

  return { token, jti };
}

/**
 * Signs a rotating HMAC-SHA256 (HS256) refresh JWT bound to a token family.
 */
export function signRefreshToken(user, familyId, config) {
  const jti = crypto.randomUUID();
  const payload = {
    fid: familyId,
    typ: 'refresh',
  };

  const token = jwt.sign(payload, config.jwt.refreshSecret, {
    algorithm: config.jwt.algorithm, // HS256
    expiresIn: config.jwt.refreshTtlSeconds,
    issuer: config.jwt.issuer,
    audience: config.jwt.audience,
    subject: String(user.id),
    jwtid: jti,
  });

  return { token, jti };
}

/**
 * Verifies an access JWT strictly enforcing HS256, issuer, audience, and expiry.
 */
export function verifyAccessToken(token, config) {
  const decoded = jwt.verify(token, config.jwt.accessSecret, {
    algorithms: [config.jwt.algorithm], // Reject alg=none or RS256 confusion
    issuer: config.jwt.issuer,
    audience: config.jwt.audience,
  });

  if (decoded.typ !== 'access') {
    throw new jwt.JsonWebTokenError('Invalid token type');
  }

  return decoded;
}

/**
 * Verifies a refresh JWT strictly enforcing HS256, issuer, audience, and expiry.
 */
export function verifyRefreshToken(token, config) {
  const decoded = jwt.verify(token, config.jwt.refreshSecret, {
    algorithms: [config.jwt.algorithm],
    issuer: config.jwt.issuer,
    audience: config.jwt.audience,
  });

  if (decoded.typ !== 'refresh' || !decoded.fid) {
    throw new jwt.JsonWebTokenError('Invalid refresh token payload');
  }

  return decoded;
}

/**
 * Hashes a raw token using SHA-256 so raw refresh tokens are never stored server-side.
 */
export function hashToken(rawToken) {
  return crypto.createHash('sha256').update(rawToken).digest('hex');
}

/**
 * Sets HTTP-only, Secure, SameSite=Lax cookies for access and refresh tokens.
 */
export function setAuthCookies(res, { accessToken, refreshToken }, config) {
  const { cookies, jwt: jwtCfg } = config;

  res.cookie(cookies.accessName, accessToken, {
    httpOnly: cookies.httpOnly,
    secure: cookies.secure,
    sameSite: cookies.sameSite,
    path: cookies.accessPath,
    maxAge: jwtCfg.accessTtlSeconds * 1000,
  });

  res.cookie(cookies.refreshName, refreshToken, {
    httpOnly: cookies.httpOnly,
    secure: cookies.secure,
    sameSite: cookies.sameSite,
    path: cookies.refreshPath,
    maxAge: jwtCfg.refreshTtlSeconds * 1000,
  });
}

/**
 * Clears both authentication cookies using matching path and security flags.
 */
export function clearAuthCookies(res, config) {
  const { cookies } = config;

  res.clearCookie(cookies.accessName, {
    httpOnly: cookies.httpOnly,
    secure: cookies.secure,
    sameSite: cookies.sameSite,
    path: cookies.accessPath,
  });

  res.clearCookie(cookies.refreshName, {
    httpOnly: cookies.httpOnly,
    secure: cookies.secure,
    sameSite: cookies.sameSite,
    path: cookies.refreshPath,
  });
}
