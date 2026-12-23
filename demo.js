import http from 'node:http';
import jwt from 'jsonwebtoken';
import { createApp } from './src/app.js';

function extractCookieMap(res) {
  const map = {};
  for (const raw of res.headers.getSetCookie()) {
    const [pair] = raw.split(';');
    const idx = pair.indexOf('=');
    map[pair.slice(0, idx).trim()] = {
      value: decodeURIComponent(pair.slice(idx + 1).trim()),
      raw,
    };
  }
  return map;
}

async function runDemo() {
  const { app } = createApp({
    loginMaxRequests: 4,
    idLookupMaxRequests: 4,
    generalMaxRequests: 100,
  });

  const server = http.createServer(app);
  await new Promise((resolve) => server.listen(0, '127.0.0.1', resolve));
  const { port } = server.address();
  const baseUrl = `http://127.0.0.1:${port}`;

  console.log('=== Secure Auth Pipeline & Sliding-Window Rate Limiter Demo ===\n');

  try {
    // 1. Login
    console.log('1) POST /auth/login (valid credentials)');
    const loginRes = await fetch(`${baseUrl}/auth/login`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ username: 'alice', password: 'AliceStrongPassword!2026' }),
    });
    const loginJson = await loginRes.json();
    const cookies = extractCookieMap(loginRes);

    console.log(`   Status: ${loginRes.status}`);
    console.log(`   Set-Cookie (access_token):  ${cookies.access_token.raw.replace(/=[^;]+/, '=<HS256_JWT>')}`);
    console.log(`   Set-Cookie (refresh_token): ${cookies.refresh_token.raw.replace(/=[^;]+/, '=<HS256_JWT>')}`);
    const decodedAccess = jwt.decode(cookies.access_token.value, { complete: true });
    console.log(`   JWT Header: ${JSON.stringify(decodedAccess.header)}`);
    console.log(`   Session JTI: ${loginJson.session.accessJti}\n`);

    // 2. Protected route with HttpOnly cookie
    console.log('2) GET /api/profile (with HttpOnly cookie)');
    const profileRes = await fetch(`${baseUrl}/api/profile`, {
      headers: { Cookie: `access_token=${encodeURIComponent(cookies.access_token.value)}` },
    });
    console.log(`   Status: ${profileRes.status}`);
    console.log(`   User: ${JSON.stringify((await profileRes.json()).profile)}\n`);

    // 3. Token Rotation & Reuse Detection
    console.log('3) POST /auth/refresh (token rotation + reuse detection)');
    const refreshRes = await fetch(`${baseUrl}/auth/refresh`, {
      method: 'POST',
      headers: { Cookie: `refresh_token=${encodeURIComponent(cookies.refresh_token.value)}` },
    });
    const refreshJson = await refreshRes.json();
    const rotatedCookies = extractCookieMap(refreshRes);
    console.log(`   Rotation Status: ${refreshRes.status} -> new accessJti=${refreshJson.session.accessJti}`);

    const replayRes = await fetch(`${baseUrl}/auth/refresh`, {
      method: 'POST',
      headers: { Cookie: `refresh_token=${encodeURIComponent(cookies.refresh_token.value)}` },
    });
    const replayJson = await replayRes.json();
    console.log(`   Replaying OLD refresh token -> Status: ${replayRes.status}, Error: ${replayJson.error}`);

    const afterRevokeRes = await fetch(`${baseUrl}/api/profile`, {
      headers: { Cookie: `access_token=${encodeURIComponent(rotatedCookies.access_token.value)}` },
    });
    console.log(`   Using NEW access token after family revocation -> Status: ${afterRevokeRes.status}, Error: ${(await afterRevokeRes.json()).error}\n`);

    // 4. Sliding-Window Rate Limiter Burst Demo (ID guessing)
    console.log('4) GET /api/users/:id (sliding-window rate limiter against automated ID guessing)');
    const login2 = await fetch(`${baseUrl}/auth/login`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ username: 'bob', password: 'BobAdminPassword!2026' }),
    });
    const bobCookies = extractCookieMap(login2);

    for (let i = 1; i <= 6; i++) {
      const guessId = 1000 + i;
      const res = await fetch(`${baseUrl}/api/users/${guessId}`, {
        headers: { Cookie: `access_token=${encodeURIComponent(bobCookies.access_token.value)}` },
      });
      const limit = res.headers.get('X-RateLimit-Limit');
      const remaining = res.headers.get('X-RateLimit-Remaining');
      const retryAfter = res.headers.get('Retry-After');
      console.log(
        `   Attempt #${i} (/api/users/${guessId}): HTTP ${res.status} | Limit=${limit} Remaining=${remaining}${retryAfter ? ` Retry-After=${retryAfter}s` : ''}`,
      );
    }
  } finally {
    await new Promise((resolve) => server.close(resolve));
  }
}

runDemo().catch((err) => {
  console.error(err);
  process.exit(1);
});
