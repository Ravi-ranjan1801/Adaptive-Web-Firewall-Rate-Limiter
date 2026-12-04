import http from 'k6/http';
import exec from 'k6/execution';
import { check } from 'k6';
import { Rate, Trend } from 'k6/metrics';

const targetRps = Number(__ENV.TARGET_RPS || 1500);
const duration = __ENV.DURATION || '30s';
const preAllocatedVUs = Number(__ENV.PREALLOCATED_VUS || 500);
const maxVUs = Number(__ENV.MAX_VUS || 2500);
const targetUrl = (__ENV.TARGET_URL || 'http://127.0.0.1:8080').replace(/\/+$/, '');
const blockAccuracy = new Rate('block_accuracy');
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
      maxVUs
    }
  },
  thresholds: {
    block_accuracy: ['rate>0.99'],
    overhead_header_presence: ['rate>0.99'],
    waf_overhead_ms: ['p(95)<2.5'],
    dropped_iterations: ['count==0']
  }
};

function sourceIp() {
  const index = exec.vu.idInTest - 1;
  const secondOctet = Math.floor(index / (254 * 254)) % 254 + 1;
  const thirdOctet = Math.floor(index / 254) % 254 + 1;
  const fourthOctet = index % 254 + 1;
  return `10.${secondOctet}.${thirdOctet}.${fourthOctet}`;
}

export default function () {
  const malicious = __ITER % 2 === 1;
  const query = malicious ? "' OR 1=1 --" : 'ordinary-search';
  const response = http.get(
    `${targetUrl}/benchmark?q=${encodeURIComponent(query)}`,
    {
      headers: {
        'X-Forwarded-For': sourceIp(),
        'User-Agent': 'k6-adaptive-waf-benchmark/1.0'
      },
      tags: { traffic: malicious ? 'malicious' : 'normal' }
    }
  );
  const expectedStatus = malicious ? 403 : 200;
  const correctlyHandled = response.status === expectedStatus;
  blockAccuracy.add(correctlyHandled);

  const overheadEntry = Object.entries(response.headers)
    .find(([name]) => name.toLowerCase() === 'x-waf-overhead-ms');
  const overheadValue = Number(overheadEntry?.[1]);
  const hasValidOverhead = Number.isFinite(overheadValue) && overheadValue >= 0;
  overheadHeaderPresence.add(hasValidOverhead);
  if (hasValidOverhead) wafOverhead.add(overheadValue);

  check(response, {
    'malicious requests are blocked and normal requests are forwarded': () => correctlyHandled
  });
}

export function handleSummary(data) {
  const p95 = data.metrics.waf_overhead_ms?.values?.['p(95)'];
  const accuracy = data.metrics.block_accuracy?.values?.rate;
  const rps = data.metrics.http_reqs?.values?.rate;
  return {
    stdout: [
      '',
      'Adaptive WAF benchmark',
      `Target RPS: ${targetRps}`,
      `Observed RPS: ${Number.isFinite(rps) ? rps.toFixed(1) : 'n/a'}`,
      `p95 WAF overhead: ${Number.isFinite(p95) ? `${p95.toFixed(3)} ms` : 'n/a'} (target < 2.5 ms)`,
      `Block accuracy: ${Number.isFinite(accuracy) ? `${(accuracy * 100).toFixed(2)}%` : 'n/a'}`,
      ''
    ].join('\n')
  };
}
