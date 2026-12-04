import http from 'k6/http';
import { check } from 'k6';
import { Rate, Trend } from 'k6/metrics';

const targetRps = Number(__ENV.TARGET_RPS || 1520);
const duration = __ENV.DURATION || '30s';
const preAllocatedVUs = Number(__ENV.PREALLOCATED_VUS || 400);
const maxVUs = Number(__ENV.MAX_VUS || 1000);
const targetUrl = (__ENV.TARGET_URL || 'http://127.0.0.1:8080').replace(/\/+$/, '');
const normalRequestSuccess = new Rate('normal_request_success');
const attackBlockAccuracy = new Rate('attack_block_accuracy');
const rateLimitObserved = new Rate('rate_limit_observed');
const overheadHeaderPresence = new Rate('overhead_header_presence');
const wafOverhead = new Trend('waf_overhead_ms', true);

export const options = {
  scenarios: {
    mixed_traffic: {
      executor: 'constant-arrival-rate',
      rate: targetRps,
      timeUnit: '1s',
      duration,
      preAllocatedVUs,
      maxVUs,
      exec: 'mixedTraffic'
    },
    attack_burst: {
      executor: 'per-vu-iterations',
      exec: 'attackBurst',
      vus: 1,
      iterations: 500,
      maxDuration: '10s'
    }
  },
  thresholds: {
    http_reqs: ['rate>1500'],
    normal_request_success: ['rate>0.99'],
    attack_block_accuracy: ['rate>0.99'],
    rate_limit_observed: ['rate>0'],
    overhead_header_presence: ['rate>0.99'],
    waf_overhead_ms: ['p(95)<8'],
    dropped_iterations: ['count==0']
  }
};

function virtualUserIp() {
  return `10.0.${Math.floor(__VU / 250)}.${__VU % 250}`;
}

function recordOverhead(response) {
  const overheadEntry = Object.entries(response.headers)
    .find(([name]) => name.toLowerCase() === 'x-waf-overhead-ms');
  const overheadValue = Number(overheadEntry?.[1]);
  const hasValidOverhead = Number.isFinite(overheadValue) && overheadValue >= 0;
  overheadHeaderPresence.add(hasValidOverhead);
  if (hasValidOverhead) wafOverhead.add(overheadValue);
}

export function mixedTraffic() {
  const response = http.get(
    `${targetUrl}/benchmark?q=ordinary-search`,
    {
      headers: {
        'X-Forwarded-For': virtualUserIp(),
        'User-Agent': 'k6-adaptive-waf-benchmark/1.0'
      },
      tags: { traffic: 'normal' }
    }
  );
  const forwarded = response.status === 200;
  normalRequestSuccess.add(forwarded);
  recordOverhead(response);

  check(response, {
    'normal requests are forwarded': () => forwarded
  });
}

export function attackBurst() {
  const attack = __ITER < 2;
  const query = attack ? "' OR 1=1 --" : 'rate-limit-burst';
  const response = http.get(
    `${targetUrl}/benchmark?q=${encodeURIComponent(query)}`,
    {
      headers: {
        'X-Forwarded-For': '192.168.99.10',
        'User-Agent': 'k6-adaptive-waf-benchmark/1.0'
      },
      tags: { traffic: attack ? 'burst_attack' : 'rate_limit_burst' }
    }
  );
  recordOverhead(response);

  if (attack) {
    const blocked = response.status === 403;
    attackBlockAccuracy.add(blocked);
    check(response, { 'burst attack is blocked by WAF': () => blocked });
    return;
  }

  const limited = response.status === 429;
  rateLimitObserved.add(limited);
  check(response, { 'burst eventually hits rate limit': () => limited || response.status === 200 });
}

export function handleSummary(data) {
  const p95 = data.metrics.waf_overhead_ms?.values?.['p(95)'];
  const normalSuccess = data.metrics.normal_request_success?.values?.rate;
  const attackAccuracy = data.metrics.attack_block_accuracy?.values?.rate;
  const rps = data.metrics.http_reqs?.values?.rate;
  const rateLimited = data.metrics.rate_limit_observed?.values?.rate;
  return {
    stdout: [
      '',
      'Adaptive WAF benchmark',
      `Target RPS: ${targetRps}`,
      `Observed RPS: ${Number.isFinite(rps) ? rps.toFixed(1) : 'n/a'}`,
      `p95 WAF overhead: ${Number.isFinite(p95) ? `${p95.toFixed(3)} ms` : 'n/a'} (target < 8 ms)`,
      `Normal request success: ${Number.isFinite(normalSuccess) ? `${(normalSuccess * 100).toFixed(2)}%` : 'n/a'}`,
      `Attack block accuracy: ${Number.isFinite(attackAccuracy) ? `${(attackAccuracy * 100).toFixed(2)}%` : 'n/a'}`,
      `Dedicated burst rate-limited: ${Number.isFinite(rateLimited) ? `${(rateLimited * 100).toFixed(2)}% of post-attack requests` : 'n/a'}`,
      ''
    ].join('\n')
  };
}
