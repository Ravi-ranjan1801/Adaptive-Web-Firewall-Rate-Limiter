function positiveNumber(name, fallback) {
  const parsed = Number(process.env[name] ?? fallback);
  if (!Number.isFinite(parsed) || parsed <= 0) {
    throw new Error(`${name} must be a positive number`);
  }
  return parsed;
}

function trustProxySetting(value) {
  if (!value || value.toLowerCase() === 'false') return false;
  if (value.toLowerCase() === 'true') return true;
  const hops = Number(value);
  return Number.isInteger(hops) && hops >= 0 ? hops : value;
}

function booleanSetting(value, fallback = false) {
  if (value === undefined) return fallback;
  return value.toLowerCase() === 'true';
}

export const config = Object.freeze({
  port: positiveNumber('PORT', 3000),
  upstreamPort: positiveNumber('UPSTREAM_PORT', 3001),
  startMockUpstream: booleanSetting(process.env.START_MOCK_UPSTREAM, true),
  upstreamUrl: process.env.UPSTREAM_URL ?? 'http://127.0.0.1:3001',
  redisUrl: process.env.REDIS_URL ?? 'redis://127.0.0.1:6379',
  trustProxy: trustProxySetting(process.env.TRUST_PROXY),
  rateLimit: Object.freeze({
    capacity: positiveNumber('RATE_LIMIT_CAPACITY', 60),
    refillRate: positiveNumber('RATE_LIMIT_REFILL_RATE', 1),
    keyPrefix: 'awaf:bucket:'
  }),
  anomalyTtlSeconds: positiveNumber('ANOMALY_TTL_SECONDS', 900),
  bodyLimit: process.env.BODY_LIMIT ?? '1mb',
  upstreamTimeoutMs: positiveNumber('UPSTREAM_TIMEOUT_MS', 5000)
});
