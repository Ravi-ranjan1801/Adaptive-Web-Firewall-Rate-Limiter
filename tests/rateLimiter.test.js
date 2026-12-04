import { describe, expect, it, vi } from 'vitest';
import { createRateLimiter } from '../src/middleware/rateLimiter.js';
import { markGatewayRequestStart } from '../src/services/requestTiming.js';

describe('rate limiter response metadata', () => {
  it('sets WAF overhead on 429 responses', async () => {
    const redis = {
      script: vi.fn().mockResolvedValue('test-sha'),
      evalsha: vi.fn().mockResolvedValue([0, 0, 1000, 10, 100, 10])
    };
    const anomalyScorer = { keyPrefix: 'awaf:anomaly:' };
    const middleware = createRateLimiter({
      redis,
      anomalyScorer,
      limits: { capacity: 100, refillRate: 10, keyPrefix: 'awaf:bucket:' },
      logger: {}
    });
    const req = {
      ip: '192.0.2.10',
      path: '/burst',
      id: 'rate-limit-test'
    };
    markGatewayRequestStart(req);
    const res = {
      headers: {},
      set(name, value) {
        if (typeof name === 'object') Object.assign(this.headers, name);
        else this.headers[name] = value;
        return this;
      },
      status(statusCode) {
        this.statusCode = statusCode;
        return this;
      },
      json(body) {
        this.body = body;
        return this;
      }
    };
    const next = vi.fn();

    await middleware(req, res, next);

    expect(res.statusCode).toBe(429);
    expect(Number(res.headers['X-WAF-Overhead-Ms'])).toBeGreaterThanOrEqual(0);
    expect(res.body.error).toBe('too_many_requests');
    expect(next).not.toHaveBeenCalled();
  });
});
