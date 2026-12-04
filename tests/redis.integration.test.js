import { randomUUID } from 'node:crypto';
import express from 'express';
import Redis from 'ioredis';
import request from 'supertest';
import { afterAll, beforeAll, describe, expect, it } from 'vitest';
import { createRateLimiter } from '../src/middleware/rateLimiter.js';
import { AnomalyScorer, adaptiveLimits } from '../src/services/anomalyScorer.js';

const redisUrl = process.env.REDIS_TEST_URL;
const redisTests = describe.skipIf(!redisUrl);

redisTests('Redis-backed limiter and anomaly decay', () => {
  let redis;
  const prefix = `awaf:test:${randomUUID()}:`;

  beforeAll(async () => {
    redis = new Redis(redisUrl, {
      lazyConnect: true,
      connectTimeout: 1000,
      maxRetriesPerRequest: 1,
      retryStrategy: () => null
    });
    await redis.connect();
  });

  afterAll(async () => {
    if (redis?.status === 'ready') await redis.quit();
    else redis?.disconnect();
  });

  it('allows only bucket capacity under concurrent requests', async () => {
    const anomalyScorer = new AnomalyScorer(redis, { keyPrefix: `${prefix}anomaly:` });
    const limits = {
      capacity: 3,
      refillRate: 0.001,
      keyPrefix: `${prefix}bucket:`
    };
    const app = express();
    app.get('/test', createRateLimiter({ redis, anomalyScorer, limits, logger: {} }), (_req, res) => {
      res.status(200).end();
    });

    const responses = await Promise.all(
      Array.from({ length: 24 }, () => request(app).get('/test'))
    );
    expect(responses.filter(({ status }) => status === 200)).toHaveLength(3);
    expect(responses.filter(({ status }) => status === 429)).toHaveLength(21);
  });

  it('applies reduced limits to an anomalous client', async () => {
    const anomalyScorer = new AnomalyScorer(redis, { keyPrefix: `${prefix}adaptive:` });
    const limits = {
      capacity: 40,
      refillRate: 2,
      keyPrefix: `${prefix}adaptive-bucket:`
    };
    await anomalyScorer.record('192.0.2.55', 6, 'test');
    const app = express();
    app.set('trust proxy', true);
    app.get('/test', createRateLimiter({ redis, anomalyScorer, limits, logger: {} }), (_req, res) => {
      res.status(200).end();
    });

    const response = await request(app)
      .get('/test')
      .set('x-forwarded-for', '192.0.2.55')
      .expect(200);
    expect(response.headers['x-ratelimit-limit']).toBe('10');
  });

  it('tightens limits for anomalies and returns to baseline after TTL expiry', async () => {
    const scorer = new AnomalyScorer(redis, {
      ttlSeconds: 1,
      keyPrefix: `${prefix}decay:`
    });
    const baseLimits = { capacity: 60, refillRate: 1 };
    await scorer.record('192.0.2.1', 7, 'test');
    expect(adaptiveLimits(await scorer.getScore('192.0.2.1'), baseLimits)).toEqual({
      capacity: 15,
      refillRate: 0.25
    });

    await new Promise((resolve) => setTimeout(resolve, 1150));
    expect(await scorer.getScore('192.0.2.1')).toBe(0);
    expect(adaptiveLimits(await scorer.getScore('192.0.2.1'), baseLimits)).toEqual(baseLimits);
  });
});
