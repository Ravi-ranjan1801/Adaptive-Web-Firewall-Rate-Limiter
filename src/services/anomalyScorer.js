const INCREMENT_SCORE_SCRIPT = `
  local score = redis.call('INCRBY', KEYS[1], ARGV[1])
  redis.call('EXPIRE', KEYS[1], ARGV[2])
  return score
`;

export class AnomalyScorer {
  constructor(redis, { ttlSeconds = 900, keyPrefix = 'awaf:anomaly:' } = {}) {
    this.redis = redis;
    this.ttlSeconds = ttlSeconds;
    this.keyPrefix = keyPrefix;
  }

  async record(ip, points, reason) {
    if (!Number.isInteger(points) || points <= 0) {
      throw new TypeError('Anomaly points must be a positive integer');
    }

    const score = await this.redis.eval(
      INCREMENT_SCORE_SCRIPT,
      1,
      `${this.keyPrefix}${ip}`,
      points,
      this.ttlSeconds
    );
    return { score: Number(score), reason };
  }

  async getScore(ip) {
    const score = await this.redis.get(`${this.keyPrefix}${ip}`);
    return Number(score ?? 0);
  }
}

export function adaptiveLimits(score, baseLimits) {
  if (score >= 10) {
    return { capacity: Math.max(1, Math.floor(baseLimits.capacity * 0.1)), refillRate: baseLimits.refillRate * 0.1 };
  }
  if (score >= 5) {
    return { capacity: Math.max(1, Math.floor(baseLimits.capacity * 0.25)), refillRate: baseLimits.refillRate * 0.25 };
  }
  return { capacity: baseLimits.capacity, refillRate: baseLimits.refillRate };
}
