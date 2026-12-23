# Secure Authentication Pipeline (HTTP-Only SameSite Cookies + Sliding-Window Rate Limiter)

A functional, self-contained Express authentication module demonstrating defense-in-depth session management per the [OWASP Session Management Cheat Sheet](https://cheatsheetseries.owasp.org/cheatsheets/Session_Management_Cheat_Sheet.html).

## Key Features
- **XSS-Resilient Cookie Storage**: Access & refresh JWTs are issued exclusively inside `HttpOnly`, `Secure`, `SameSite=Lax` cookies (`Set-Cookie`) — never stored in `localStorage` or `sessionStorage`.
- **HMAC-SHA256 Signed JWTs**: Short-lived access tokens (`15m`) and rotating refresh tokens (`7d`) signed with `HS256`, strict algorithm allowlisting, `iss`/`aud`/`sub`/`jti` claims, and `scrypt` + `timingSafeEqual` password verification.
- **Refresh Token Rotation & Reuse Detection**: Each refresh rotates the token within its family (`InMemoryTokenStore`) and stores only its SHA-256 hash. Replaying a previously rotated token revokes the entire session family immediately.
- **Sliding-Window Rate Limiter**: `MemorySlidingWindowStore` (plus an optional `UpstashSlidingWindowStore` REST adapter via `UPSTASH_REDIS_REST_URL` and `UPSTASH_REDIS_REST_TOKEN`) emitting `X-RateLimit-Limit`, `X-RateLimit-Remaining`, `X-RateLimit-Reset`, and HTTP `429` + `Retry-After` on login bursts and user ID enumeration attempts.
- **Risk Analysis**: See [`SECURITY_ANALYSIS.md`](./SECURITY_ANALYSIS.md) for a detailed breakdown of `localStorage`/`sessionStorage` XSS exposure vs. cookie-based defenses.

## Project Structure
```
├── SECURITY_ANALYSIS.md            # XSS / localStorage risk analysis & defense architecture
├── demo.js                         # Automated CLI walkthrough & rate-limiter burst demo
├── src/
│   ├── app.js                      # Express app assembly, CSP/security headers, interactive UI
│   ├── config.js                   # Token TTLs, cookie flags, rate-limit thresholds
│   ├── server.js                   # HTTP server entrypoint
│   ├── crypto/
│   │   ├── passwords.js            # scrypt hashing & timingSafeEqual verification
│   │   └── tokens.js               # HS256 JWT signing/verification & HttpOnly cookie helpers
│   ├── middleware/
│   │   ├── auth.js                 # Cookie JWT verification & Same-Origin CSRF guard
│   │   └── rateLimiter.js          # Sliding-window middleware & X-RateLimit-* headers
│   ├── routes/
│   │   ├── auth.js                 # POST /auth/login, /auth/refresh, /auth/logout
│   │   └── api.js                  # GET /api/profile, GET /api/users/:id
│   └── stores/
│       ├── rateLimiterStore.js     # MemorySlidingWindowStore & UpstashSlidingWindowStore
│       ├── tokenStore.js           # Refresh token family rotation & reuse detection
│       └── userStore.js            # In-memory user directory with constant-time dummy check
└── tests/
    └── auth.test.js                # Unit & integration tests (node --test)
```

## Quick Start
```bash
# Run automated unit & integration tests
npm test

# Run the CLI authentication, token rotation, & rate-limiter burst demo
npm run demo

# Start the interactive server (http://localhost:3000)
npm start
```

### Seed Demo Accounts
- `alice` / `AliceStrongPassword!2026` (`role: user`, `id: 1001`)
- `bob` / `BobAdminPassword!2026` (`role: admin`, `id: 1002`)

### Environment Variables (Optional)
- `PORT` (default `3000`)
- `ACCESS_TOKEN_SECRET`, `REFRESH_TOKEN_SECRET` (defaults to random 256-bit keys at startup)
- `COOKIE_SECURE` (default `true`)
- `UPSTASH_REDIS_REST_URL`, `UPSTASH_REDIS_REST_TOKEN` (enables Upstash Redis sliding-window store)
