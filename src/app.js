import cookieParser from 'cookie-parser';
import express from 'express';
import { createConfig } from './config.js';
import { createAuthMiddleware } from './middleware/auth.js';
import { createRateLimiter } from './middleware/rateLimiter.js';
import { createApiRouter } from './routes/api.js';
import { createAuthRouter } from './routes/auth.js';
import { createRateLimiterStore } from './stores/rateLimiterStore.js';
import { InMemoryTokenStore } from './stores/tokenStore.js';
import { InMemoryUserStore } from './stores/userStore.js';

export function createApp(overrides = {}) {
  const config = overrides.config ?? createConfig(overrides);
  const userStore = overrides.userStore ?? new InMemoryUserStore();
  const tokenStore = overrides.tokenStore ?? new InMemoryTokenStore();
  const rateLimiterStore = overrides.rateLimiterStore ?? createRateLimiterStore(config);

  const app = express();
  app.disable('x-powered-by');

  // Security headers (defense-in-depth against XSS and clickjacking)
  app.use((req, res, next) => {
    res.setHeader('X-Content-Type-Options', 'nosniff');
    res.setHeader('X-Frame-Options', 'DENY');
    res.setHeader('Referrer-Policy', 'strict-origin-when-cross-origin');
    res.setHeader(
      'Content-Security-Policy',
      "default-src 'self'; script-src 'self'; style-src 'self' 'unsafe-inline'; object-src 'none'; base-uri 'self'; frame-ancestors 'none'",
    );
    next();
  });

  app.use(express.json({ limit: '16kb' }));
  app.use(cookieParser());

  // Global sliding-window rate limiter on all routes
  const generalLimiter = createRateLimiter({
    store: rateLimiterStore,
    windowMs: config.rateLimit.general.windowMs,
    maxRequests: config.rateLimit.general.maxRequests,
    scope: 'global',
  });
  app.use(generalLimiter);

  const authenticate = createAuthMiddleware({ config, tokenStore });

  app.get('/health', (req, res) => {
    res.status(200).json({ status: 'ok', store: rateLimiterStore.constructor.name });
  });

  app.use('/auth', createAuthRouter({ config, userStore, tokenStore, rateLimiterStore }));
  app.use('/api', createApiRouter({ config, userStore, authenticate, rateLimiterStore }));

  // Minimal interactive demo page verifying HttpOnly isolation (document.cookie cannot read tokens)
  app.get('/', (req, res) => {
    res.type('html').send(DEMO_HTML);
  });

  app.get('/demo.js', (req, res) => {
    res.type('application/javascript').send(DEMO_CLIENT_JS);
  });

  // Centralized error handler
  app.use((err, req, res, _next) => {
    if (err?.type === 'entity.parse.failed') {
      return res.status(400).json({ error: 'INVALID_JSON', message: 'Malformed JSON body.' });
    }
    return res.status(500).json({ error: 'INTERNAL_ERROR', message: 'An unexpected error occurred.' });
  });

  return { app, config, userStore, tokenStore, rateLimiterStore };
}

const DEMO_HTML = `<!doctype html>
<html lang="en">
<head>
  <meta charset="utf-8" />
  <title>Secure Cookie Auth & Rate-Limiter Demo</title>
  <style>
    body { font-family: system-ui, sans-serif; max-width: 820px; margin: 2rem auto; padding: 0 1rem; line-height: 1.5; background: #0f172a; color: #e2e8f0; }
    h1, h2 { color: #38bdf8; }
    .card { background: #1e293b; border: 1px solid #334155; border-radius: 8px; padding: 1rem; margin-bottom: 1rem; }
    button { background: #0284c7; color: #fff; border: none; padding: 0.5rem 0.9rem; border-radius: 6px; cursor: pointer; margin-right: 0.5rem; margin-top: 0.4rem; }
    button:hover { background: #0369a1; }
    input { padding: 0.45rem; border-radius: 4px; border: 1px solid #475569; background: #0f172a; color: #f8fafc; margin-right: 0.5rem; }
    pre { background: #020617; padding: 0.8rem; border-radius: 6px; overflow-x: auto; font-size: 0.85rem; border: 1px solid #1e293b; }
  </style>
</head>
<body>
  <h1>Secure HttpOnly Cookie Auth &amp; Rate-Limiter Demo</h1>
  <div class="card">
    <h2>1. Login (Issues HttpOnly, Secure, SameSite=Lax JWT Cookies)</h2>
    <input id="username" value="alice" placeholder="username" />
    <input id="password" type="password" value="AliceStrongPassword!2026" placeholder="password" />
    <button id="btn-login">Login</button>
    <button id="btn-profile">Get Profile</button>
    <button id="btn-refresh">Rotate Token</button>
    <button id="btn-logout">Logout</button>
  </div>
  <div class="card">
    <h2>2. Simulated XSS Inspection</h2>
    <p><code>document.cookie</code> and <code>localStorage</code> cannot access <code>access_token</code> or <code>refresh_token</code>.</p>
    <button id="btn-xss">Inspect document.cookie &amp; localStorage</button>
  </div>
  <div class="card">
    <h2>3. Sliding-Window Rate Limiter Burst Test</h2>
    <button id="btn-burst">Fire 10 Rapid /api/users/1002 Guesses</button>
  </div>
  <pre id="output">Ready. Click Login to start.</pre>
  <script src="/demo.js"></script>
</body>
</html>`;

const DEMO_CLIENT_JS = `const out = document.getElementById('output');
function log(title, data) {
  out.textContent = title + '\\n' + JSON.stringify(data, null, 2);
}
async function callApi(url, method = 'GET', body = null) {
  const res = await fetch(url, {
    method,
    credentials: 'include',
    headers: body ? { 'Content-Type': 'application/json' } : {},
    body: body ? JSON.stringify(body) : undefined,
  });
  const json = await res.json().catch(() => ({}));
  return {
    status: res.status,
    rateLimit: {
      limit: res.headers.get('X-RateLimit-Limit'),
      remaining: res.headers.get('X-RateLimit-Remaining'),
      reset: res.headers.get('X-RateLimit-Reset'),
      retryAfter: res.headers.get('Retry-After'),
    },
    body: json,
  };
}
document.getElementById('btn-login').addEventListener('click', async () => {
  const username = document.getElementById('username').value;
  const password = document.getElementById('password').value;
  log('POST /auth/login', await callApi('/auth/login', 'POST', { username, password }));
});
document.getElementById('btn-profile').addEventListener('click', async () => {
  log('GET /api/profile', await callApi('/api/profile'));
});
document.getElementById('btn-refresh').addEventListener('click', async () => {
  log('POST /auth/refresh', await callApi('/auth/refresh', 'POST'));
});
document.getElementById('btn-logout').addEventListener('click', async () => {
  log('POST /auth/logout', await callApi('/auth/logout', 'POST'));
});
document.getElementById('btn-xss').addEventListener('click', () => {
  log('Simulated XSS Read Attempt', {
    documentCookie: document.cookie || '(empty - HttpOnly cookies hidden from JS!)',
    localStorageKeys: Object.keys(localStorage),
    sessionStorageKeys: Object.keys(sessionStorage),
  });
});
document.getElementById('btn-burst').addEventListener('click', async () => {
  const results = [];
  for (let i = 1; i <= 10; i++) {
    const r = await callApi('/api/users/' + (1000 + i));
    results.push({ attempt: i, status: r.status, remaining: r.rateLimit.remaining, error: r.body.error });
  }
  log('ID Enumeration Burst Results', results);
});`;
