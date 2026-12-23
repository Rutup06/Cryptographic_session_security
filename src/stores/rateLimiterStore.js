/**
 * Sliding Window Counter Rate Limiter Stores:
 * 1. MemorySlidingWindowStore (default, zero-dependency, O(1) per key)
 * 2. UpstashSlidingWindowStore (Redis REST API adapter for distributed deployments)
 *
 * Sliding Window Counter formula:
 *   estimatedCount = prevWindowCount * (1 - elapsedInCurrentWindow / windowMs) + currWindowCount
 */

export class MemorySlidingWindowStore {
  constructor({ nowFn = () => Date.now(), maxKeys = 50_000 } = {}) {
    this.nowFn = nowFn;
    this.maxKeys = maxKeys;
    /** @type {Map<string, { currentWindowId: number, currentCount: number, prevWindowId: number, prevCount: number, windowMs: number }>} */
    this.buckets = new Map();
  }

  /**
   * Consumes 1 request token from the sliding window for `key`.
   */
  async consume(key, { windowMs, maxRequests }) {
    const now = this.nowFn();
    const currentWindowId = Math.floor(now / windowMs);
    const windowStart = currentWindowId * windowMs;
    const elapsedRatio = (now - windowStart) / windowMs;
    const prevWeight = Math.max(0, 1 - elapsedRatio);

    let entry = this.buckets.get(key);
    if (!entry) {
      this.#pruneIfNeeded(now);
      entry = {
        currentWindowId,
        currentCount: 0,
        prevWindowId: currentWindowId - 1,
        prevCount: 0,
        windowMs,
      };
      this.buckets.set(key, entry);
    } else if (entry.currentWindowId !== currentWindowId) {
      if (entry.currentWindowId === currentWindowId - 1) {
        entry.prevWindowId = entry.currentWindowId;
        entry.prevCount = entry.currentCount;
      } else {
        entry.prevWindowId = currentWindowId - 1;
        entry.prevCount = 0;
      }
      entry.currentWindowId = currentWindowId;
      entry.currentCount = 0;
      entry.windowMs = windowMs;
    }

    const effectivePrev = entry.prevWindowId === currentWindowId - 1 ? entry.prevCount : 0;
    const estimatedBefore = effectivePrev * prevWeight + entry.currentCount;
    const resetAtMs = windowStart + windowMs;
    const resetEpochSeconds = Math.ceil(resetAtMs / 1000);

    if (estimatedBefore + 1 > maxRequests) {
      const retryAfterMs = this.#computeRetryAfterMs({
        effectivePrev,
        currentCount: entry.currentCount,
        maxRequests,
        elapsedRatio,
        windowMs,
        now,
        resetAtMs,
      });

      return {
        allowed: false,
        limit: maxRequests,
        remaining: 0,
        resetEpochSeconds,
        retryAfterSeconds: Math.max(1, Math.ceil(retryAfterMs / 1000)),
        estimatedCount: Number(estimatedBefore.toFixed(2)),
      };
    }

    entry.currentCount += 1;
    const estimatedAfter = effectivePrev * prevWeight + entry.currentCount;
    const remaining = Math.max(0, Math.floor(maxRequests - estimatedAfter));

    return {
      allowed: true,
      limit: maxRequests,
      remaining,
      resetEpochSeconds,
      retryAfterSeconds: 0,
      estimatedCount: Number(estimatedAfter.toFixed(2)),
    };
  }

  async reset(key) {
    this.buckets.delete(key);
  }

  #computeRetryAfterMs({ effectivePrev, currentCount, maxRequests, elapsedRatio, windowMs, now, resetAtMs }) {
    if (currentCount >= maxRequests || effectivePrev <= 0) {
      return Math.max(1000, resetAtMs - now);
    }

    const targetPrevContribution = Math.max(0, maxRequests - currentCount - 1);
    const requiredElapsedRatio = 1 - targetPrevContribution / effectivePrev;
    const deltaRatio = Math.max(0, requiredElapsedRatio - elapsedRatio);
    return Math.max(1000, Math.ceil(deltaRatio * windowMs));
  }

  #pruneIfNeeded(now) {
    if (this.buckets.size < this.maxKeys) {
      return;
    }
    for (const [k, v] of this.buckets.entries()) {
      const activeWindow = Math.floor(now / v.windowMs);
      if (v.currentWindowId < activeWindow - 1) {
        this.buckets.delete(k);
      }
    }
  }
}

/**
 * Upstash Redis REST Sliding Window Counter Store.
 * Uses Upstash's HTTP /pipeline endpoint so no native TCP Redis driver is required.
 */
export class UpstashSlidingWindowStore {
  constructor({ url, token, prefix = 'rl:', nowFn = () => Date.now() }) {
    if (!url || !token) {
      throw new Error('UpstashSlidingWindowStore requires url and token');
    }
    this.url = url.replace(/\/+$/, '');
    this.token = token;
    this.prefix = prefix;
    this.nowFn = nowFn;
  }

  async consume(key, { windowMs, maxRequests }) {
    const now = this.nowFn();
    const currentWindowId = Math.floor(now / windowMs);
    const prevWindowId = currentWindowId - 1;
    const windowStart = currentWindowId * windowMs;
    const elapsedRatio = (now - windowStart) / windowMs;
    const prevWeight = Math.max(0, 1 - elapsedRatio);

    const currKey = `${this.prefix}${key}:${currentWindowId}`;
    const prevKey = `${this.prefix}${key}:${prevWindowId}`;

    const [prevRaw, currRaw] = await this.#pipeline([
      ['GET', prevKey],
      ['GET', currKey],
    ]);

    const prevCount = Number(prevRaw?.result ?? 0) || 0;
    const currCount = Number(currRaw?.result ?? 0) || 0;
    const estimatedBefore = prevCount * prevWeight + currCount;
    const resetAtMs = windowStart + windowMs;
    const resetEpochSeconds = Math.ceil(resetAtMs / 1000);

    if (estimatedBefore + 1 > maxRequests) {
      return {
        allowed: false,
        limit: maxRequests,
        remaining: 0,
        resetEpochSeconds,
        retryAfterSeconds: Math.max(1, Math.ceil((resetAtMs - now) / 1000)),
        estimatedCount: Number(estimatedBefore.toFixed(2)),
      };
    }

    const [incrRes] = await this.#pipeline([
      ['INCR', currKey],
      ['PEXPIRE', currKey, String(windowMs * 2)],
    ]);

    const newCurrCount = Number(incrRes?.result ?? currCount + 1);
    const estimatedAfter = prevCount * prevWeight + newCurrCount;

    return {
      allowed: true,
      limit: maxRequests,
      remaining: Math.max(0, Math.floor(maxRequests - estimatedAfter)),
      resetEpochSeconds,
      retryAfterSeconds: 0,
      estimatedCount: Number(estimatedAfter.toFixed(2)),
    };
  }

  async #pipeline(commands) {
    const response = await fetch(`${this.url}/pipeline`, {
      method: 'POST',
      headers: {
        Authorization: `Bearer ${this.token}`,
        'Content-Type': 'application/json',
      },
      body: JSON.stringify(commands),
    });

    if (!response.ok) {
      throw new Error(`Upstash Redis request failed with status ${response.status}`);
    }

    return response.json();
  }
}

export function createRateLimiterStore(config, options = {}) {
  if (config?.upstash?.url && config?.upstash?.token) {
    return new UpstashSlidingWindowStore({
      url: config.upstash.url,
      token: config.upstash.token,
      ...options,
    });
  }
  return new MemorySlidingWindowStore(options);
}
