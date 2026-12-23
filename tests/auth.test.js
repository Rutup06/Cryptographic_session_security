import assert from 'node:assert/strict';
import http from 'node:http';
import { after, before, describe, it } from 'node:test';
import jwt from 'jsonwebtoken';
import { createApp } from '../src/app.js';
import { hashPassword, verifyPassword } from '../src/crypto/passwords.js';
import { MemorySlidingWindowStore } from '../src/stores/rateLimiterStore.js';

function parseSetCookies(res) {
  const raw = res.headers.getSetCookie();
  const cookies = {};
  for (const header of raw) {
    const parts = header.split(';').map((p) => p.trim());
    const [nameVal, ...attrs] = parts;
    const eqIdx = nameVal.indexOf('=');
    const name = nameVal.slice(0, eqIdx);
    const value = decodeURIComponent(nameVal.slice(eqIdx + 1));
    const flags = new Map();
    for (const attr of attrs) {
      const idx = attr.indexOf('=');
      if (idx === -1) {
        flags.set(attr.toLowerCase(), true);
      } else {
        flags.set(attr.slice(0, idx).toLowerCase(), attr.slice(idx + 1));
      }
    }
    cookies[name] = { value, flags, raw: header };
  }
  return cookies;
}

function buildCookieHeader(cookieJar) {
  return Object.entries(cookieJar)
    .map(([k, v]) => `${k}=${encodeURIComponent(v.value)}`)
    .join('; ');
}

async function startTestServer(overrides = {}) {
  const instance = createApp({
    loginMaxRequests: 4,
    idLookupMaxRequests: 4,
    generalMaxRequests: 200,
    ...overrides,
  });

  const server = http.createServer(instance.app);
  await new Promise((resolve) => server.listen(0, '127.0.0.1', resolve));
  const addr = server.address();
  const baseUrl = `http://127.0.0.1:${addr.port}`;

  return {
    ...instance,
    server,
    baseUrl,
    close: () => new Promise((resolve) => server.close(resolve)),
  };
}

describe('Password Hashing (scrypt + timingSafeEqual)', () => {
  it('hashes and verifies passwords with unique random salts', () => {
    const h1 = hashPassword('MySecretPass!1');
    const h2 = hashPassword('MySecretPass!1');
    assert.notEqual(h1, h2);
    assert.equal(verifyPassword('MySecretPass!1', h1), true);
    assert.equal(verifyPassword('WrongPass', h1), false);
  });
});

describe('Sliding Window Counter Store', () => {
  it('smooths bursts across window boundaries instead of allowing 2x fixed-window spikes', async () => {
    let now = 100_000; // Start aligned to 10s window (windowId = 10)
    const store = new MemorySlidingWindowStore({ nowFn: () => now });
    const opts = { windowMs: 10_000, maxRequests: 4 };

    // Send 4 requests at 9.0s into window 10 (all allowed)
    now = 109_000;
    for (let i = 0; i < 4; i++) {
      const res = await store.consume('ip:1.2.3.4', opts);
      assert.equal(res.allowed, true);
    }
    const blockedInSameWin = await store.consume('ip:1.2.3.4', opts);
    assert.equal(blockedInSameWin.allowed, false);
    assert.equal(blockedInSameWin.remaining, 0);

    // Move 2s into window 11 (elapsedRatio = 0.2 -> prevWeight = 0.8)
    // Estimated count from previous window = 4 * 0.8 = 3.2 -> 3.2 + 1 = 4.2 > 4 (blocked!)
    now = 112_000;
    const boundaryBurst = await store.consume('ip:1.2.3.4', opts);
    assert.equal(boundaryBurst.allowed, false);

    // Move 5s into window 11 (elapsedRatio = 0.5 -> prevWeight = 0.5)
    // Estimated count = 4 * 0.5 = 2.0 -> up to 2 requests allowed now (2+1=3, 3+1=4)
    now = 115_000;
    const r1 = await store.consume('ip:1.2.3.4', opts);
    const r2 = await store.consume('ip:1.2.3.4', opts);
    const r3 = await store.consume('ip:1.2.3.4', opts);
    assert.equal(r1.allowed, true);
    assert.equal(r2.allowed, true);
    assert.equal(r3.allowed, false);
  });
});

describe('Secure Authentication Pipeline Integration', () => {
  let ctx;

  before(async () => {
    ctx = await startTestServer();
  });

  after(async () => {
    await ctx.close();
  });

  it('issues HS256 JWTs inside HttpOnly, Secure, SameSite=Lax cookies on login', async () => {
    const res = await fetch(`${ctx.baseUrl}/auth/login`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ username: 'alice', password: 'AliceStrongPassword!2026' }),
    });

    assert.equal(res.status, 200);
    const body = await res.json();
    assert.equal(body.user.username, 'alice');
    assert.equal(body.user.passwordHash, undefined);

    const cookies = parseSetCookies(res);
    assert.ok(cookies.access_token, 'access_token cookie must be set');
    assert.ok(cookies.refresh_token, 'refresh_token cookie must be set');

    for (const [name, cookie] of Object.entries(cookies)) {
      assert.equal(cookie.flags.get('httponly'), true, `${name} must be HttpOnly`);
      assert.equal(cookie.flags.get('secure'), true, `${name} must be Secure`);
      assert.equal(cookie.flags.get('samesite')?.toLowerCase(), 'lax', `${name} must be SameSite=Lax`);
    }

    assert.equal(cookies.access_token.flags.get('path'), '/');
    assert.equal(cookies.refresh_token.flags.get('path'), '/auth');

    const decodedHeader = jwt.decode(cookies.access_token.value, { complete: true }).header;
    assert.equal(decodedHeader.alg, 'HS256');
  });

  it('rejects missing, tampered, alg=none, and expired tokens on protected routes', async () => {
    // 1. Missing cookie
    const noAuth = await fetch(`${ctx.baseUrl}/api/profile`);
    assert.equal(noAuth.status, 401);

    // 2. Tampered signature
    const loginRes = await fetch(`${ctx.baseUrl}/auth/login`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ username: 'alice', password: 'AliceStrongPassword!2026' }),
    });
    const cookies = parseSetCookies(loginRes);
    const parts = cookies.access_token.value.split('.');
    const tampered = `${parts[0]}.${parts[1]}.tamperedsignature123`;

    const tamperedRes = await fetch(`${ctx.baseUrl}/api/profile`, {
      headers: { Cookie: `access_token=${encodeURIComponent(tampered)}` },
    });
    assert.equal(tamperedRes.status, 401);
    assert.equal((await tamperedRes.json()).error, 'INVALID_TOKEN');

    // 3. alg=none attack
    const unsignedHeader = Buffer.from(JSON.stringify({ alg: 'none', typ: 'JWT' })).toString('base64url');
    const algNoneToken = `${unsignedHeader}.${parts[1]}.`;
    const algNoneRes = await fetch(`${ctx.baseUrl}/api/profile`, {
      headers: { Cookie: `access_token=${encodeURIComponent(algNoneToken)}` },
    });
    assert.equal(algNoneRes.status, 401);

    // 4. Valid cookie succeeds
    const validRes = await fetch(`${ctx.baseUrl}/api/profile`, {
      headers: { Cookie: buildCookieHeader({ access_token: cookies.access_token }) },
    });
    assert.equal(validRes.status, 200);
    const profileBody = await validRes.json();
    assert.equal(profileBody.profile.username, 'alice');
  });

  it('rejects expired JWT tokens', async () => {
    const shortCtx = await startTestServer({ accessTtlSeconds: -10 });
    try {
      const loginRes = await fetch(`${shortCtx.baseUrl}/auth/login`, {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ username: 'alice', password: 'AliceStrongPassword!2026' }),
      });
      const cookies = parseSetCookies(loginRes);
      const profileRes = await fetch(`${shortCtx.baseUrl}/api/profile`, {
        headers: { Cookie: `access_token=${encodeURIComponent(cookies.access_token.value)}` },
      });
      assert.equal(profileRes.status, 401);
      assert.equal((await profileRes.json()).error, 'TOKEN_EXPIRED');
    } finally {
      await shortCtx.close();
    }
  });

  it('rotates refresh tokens and revokes the entire session family on token reuse', async () => {
    const freshCtx = await startTestServer();
    try {
      const loginRes = await fetch(`${freshCtx.baseUrl}/auth/login`, {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ username: 'alice', password: 'AliceStrongPassword!2026' }),
      });
      const initialCookies = parseSetCookies(loginRes);

      // Legitimate rotation #1
      const refreshRes = await fetch(`${freshCtx.baseUrl}/auth/refresh`, {
        method: 'POST',
        headers: { Cookie: `refresh_token=${encodeURIComponent(initialCookies.refresh_token.value)}` },
      });
      assert.equal(refreshRes.status, 200);
      const rotatedCookies = parseSetCookies(refreshRes);
      assert.notEqual(rotatedCookies.refresh_token.value, initialCookies.refresh_token.value);
      assert.notEqual(rotatedCookies.access_token.value, initialCookies.access_token.value);

      // Attacker replays the OLD refresh token -> TOKEN_REUSE_DETECTED!
      const replayRes = await fetch(`${freshCtx.baseUrl}/auth/refresh`, {
        method: 'POST',
        headers: { Cookie: `refresh_token=${encodeURIComponent(initialCookies.refresh_token.value)}` },
      });
      assert.equal(replayRes.status, 401);
      assert.equal((await replayRes.json()).error, 'TOKEN_REUSE_DETECTED');

      // Entire family is now revoked, so even the newer rotated tokens are rejected!
      const postRevokeProfile = await fetch(`${freshCtx.baseUrl}/api/profile`, {
        headers: { Cookie: `access_token=${encodeURIComponent(rotatedCookies.access_token.value)}` },
      });
      assert.equal(postRevokeProfile.status, 401);
      assert.equal((await postRevokeProfile.json()).error, 'SESSION_REVOKED');

      const postRevokeRefresh = await fetch(`${freshCtx.baseUrl}/auth/refresh`, {
        method: 'POST',
        headers: { Cookie: `refresh_token=${encodeURIComponent(rotatedCookies.refresh_token.value)}` },
      });
      assert.equal(postRevokeRefresh.status, 401);
      assert.equal((await postRevokeRefresh.json()).error, 'FAMILY_REVOKED');
    } finally {
      await freshCtx.close();
    }
  });

  it('revokes session and clears cookies on logout', async () => {
    const freshCtx = await startTestServer();
    try {
      const loginRes = await fetch(`${freshCtx.baseUrl}/auth/login`, {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ username: 'bob', password: 'BobAdminPassword!2026' }),
      });
      const cookies = parseSetCookies(loginRes);

      const logoutRes = await fetch(`${freshCtx.baseUrl}/auth/logout`, {
        method: 'POST',
        headers: { Cookie: buildCookieHeader(cookies) },
      });
      assert.equal(logoutRes.status, 200);
      const cleared = parseSetCookies(logoutRes);
      assert.equal(cleared.access_token.value, '');
      assert.equal(cleared.refresh_token.value, '');

      const profileAfterLogout = await fetch(`${freshCtx.baseUrl}/api/profile`, {
        headers: { Cookie: `access_token=${encodeURIComponent(cookies.access_token.value)}` },
      });
      assert.equal(profileAfterLogout.status, 401);
      assert.equal((await profileAfterLogout.json()).error, 'SESSION_REVOKED');
    } finally {
      await freshCtx.close();
    }
  });

  it('blocks cross-origin state-changing requests (CSRF Origin defense)', async () => {
    const res = await fetch(`${ctx.baseUrl}/auth/logout`, {
      method: 'POST',
      headers: { Origin: 'https://evil-attacker.example' },
    });
    assert.equal(res.status, 403);
    assert.equal((await res.json()).error, 'CSRF_ORIGIN_MISMATCH');
  });

  it('throttles login brute-force bursts with X-RateLimit-* headers and HTTP 429', async () => {
    const rlCtx = await startTestServer({ loginMaxRequests: 3 });
    try {
      for (let i = 1; i <= 3; i++) {
        const res = await fetch(`${rlCtx.baseUrl}/auth/login`, {
          method: 'POST',
          headers: { 'Content-Type': 'application/json' },
          body: JSON.stringify({ username: 'target-user', password: `wrong-${i}` }),
        });
        assert.equal(res.status, 401);
        assert.equal(res.headers.get('X-RateLimit-Limit'), '3');
        assert.equal(res.headers.get('X-RateLimit-Remaining'), String(3 - i));
        assert.ok(res.headers.get('X-RateLimit-Reset'));
      }

      const throttledLogin = await fetch(`${rlCtx.baseUrl}/auth/login`, {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ username: 'target-user', password: 'wrong-4' }),
      });
      assert.equal(throttledLogin.status, 429);
      assert.equal(throttledLogin.headers.get('X-RateLimit-Remaining'), '0');
      assert.ok(Number(throttledLogin.headers.get('Retry-After')) >= 1);
    } finally {
      await rlCtx.close();
    }
  });

  it('throttles automated ID-guessing bursts on /api/users/:id with HTTP 429 and enforces RBAC', async () => {
    const rlCtx = await startTestServer({ idLookupMaxRequests: 3 });
    try {
      const loginAlice = await fetch(`${rlCtx.baseUrl}/auth/login`, {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ username: 'alice', password: 'AliceStrongPassword!2026' }),
      });
      assert.equal(loginAlice.status, 200);
      const aliceCookies = parseSetCookies(loginAlice);

      // Alice tries accessing 3 IDs (own + 2 others) -> first 3 pass rate limit (200 / 403)
      const ownRes = await fetch(`${rlCtx.baseUrl}/api/users/1001`, {
        headers: { Cookie: `access_token=${encodeURIComponent(aliceCookies.access_token.value)}` },
      });
      assert.equal(ownRes.status, 200);
      assert.equal(ownRes.headers.get('X-RateLimit-Remaining'), '2');

      const other1 = await fetch(`${rlCtx.baseUrl}/api/users/1002`, {
        headers: { Cookie: `access_token=${encodeURIComponent(aliceCookies.access_token.value)}` },
      });
      assert.equal(other1.status, 403);
      assert.equal(other1.headers.get('X-RateLimit-Remaining'), '1');

      const other2 = await fetch(`${rlCtx.baseUrl}/api/users/1003`, {
        headers: { Cookie: `access_token=${encodeURIComponent(aliceCookies.access_token.value)}` },
      });
      assert.equal(other2.status, 403);
      assert.equal(other2.headers.get('X-RateLimit-Remaining'), '0');

      // 4th guess is blocked with 429 Too Many Requests!
      const guess4 = await fetch(`${rlCtx.baseUrl}/api/users/1004`, {
        headers: { Cookie: `access_token=${encodeURIComponent(aliceCookies.access_token.value)}` },
      });
      assert.equal(guess4.status, 429);
      assert.ok(Number(guess4.headers.get('Retry-After')) >= 1);
    } finally {
      await rlCtx.close();
    }
  });
});
