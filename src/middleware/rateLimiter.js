import { readFile } from 'node:fs/promises';
import { fileURLToPath } from 'node:url';
import { adaptiveLimits } from '../services/anomalyScorer.js';

const LUA_PATH = new URL('../lua/tokenBucket.lua', import.meta.url);
let scriptPromise;

async function loadScript(redis) {
  if (!scriptPromise) {
    scriptPromise = readFile(fileURLToPath(LUA_PATH), 'utf8')
      .then((script) => redis.script('LOAD', script))
      .catch((error) => {
        scriptPromise = undefined;
        throw error;
      });
  }
  return scriptPromise;
}

function getClientKey(req) {
  return req.ip || req.socket.remoteAddress || 'unknown';
}

export function createRateLimiter({ redis, anomalyScorer, limits, telemetry, logger = console }) {
  if (!redis || !anomalyScorer || !limits) {
    throw new TypeError('redis, anomalyScorer, and limits are required');
  }

  let redisAvailable = true;
  return async function rateLimiter(req, res, next) {
    const ip = getClientKey(req);
    try {
      const anomalyScore = await anomalyScorer.getScore(ip);
      const effectiveLimits = adaptiveLimits(anomalyScore, limits);
      const sha = await loadScript(redis);
      const key = `${limits.keyPrefix}${ip}`;
      let result;
      try {
        result = await redis.evalsha(
          sha,
          1,
          key,
          effectiveLimits.capacity,
          effectiveLimits.refillRate
        );
      } catch (error) {
        if (!String(error.message).includes('NOSCRIPT')) throw error;
        scriptPromise = undefined;
        const refreshedSha = await loadScript(redis);
        result = await redis.evalsha(
          refreshedSha,
          1,
          key,
          effectiveLimits.capacity,
          effectiveLimits.refillRate
        );
      }

      if (!redisAvailable) {
        logger.info?.('Redis rate limiting recovered');
        redisAvailable = true;
      }
      const [allowed, remaining, retryAfterMs] = result.map(Number);
      if (anomalyScore >= 5) {
        telemetry?.recordAdaptiveThrottle({ ip, score: anomalyScore, limits: effectiveLimits });
      }
      res.set({
        'X-RateLimit-Limit': String(effectiveLimits.capacity),
        'X-RateLimit-Remaining': String(Math.max(0, remaining))
      });
      if (allowed === 1) return next();

      req.rateLimited = true;
      telemetry?.recordRateLimit({ ip, path: req.path });
      res.set('Retry-After', String(Math.max(1, Math.ceil(retryAfterMs / 1000))));
      return res.status(429).json({
        error: 'too_many_requests',
        message: 'Rate limit exceeded',
        retryAfterMs,
        requestId: req.id
      });
    } catch (error) {
      if (redisAvailable) {
        logger.warn?.('Redis unavailable; rate limiting is temporarily fail-open', {
          error: error.message
        });
        redisAvailable = false;
      }
      return next();
    }
  };
}
