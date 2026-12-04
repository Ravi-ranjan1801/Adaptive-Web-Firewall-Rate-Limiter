import { createServer } from 'node:http';
import { once } from 'node:events';
import WebSocket from 'ws';
import { afterEach, describe, expect, it } from 'vitest';
import { createTelemetry } from '../src/services/telemetry.js';

function waitForBatch(socket) {
  return new Promise((resolve) => {
    const onMessage = (data) => {
      const message = JSON.parse(data.toString());
      if (message.type !== 'events') return;
      socket.off('message', onMessage);
      resolve(message);
    };
    socket.on('message', onMessage);
  });
}

describe('WebSocket threat telemetry', () => {
  let server;
  let telemetry;
  let socket;

  afterEach(async () => {
    socket?.terminate();
    telemetry?.close();
    if (server?.listening) await new Promise((resolve) => server.close(resolve));
    socket = undefined;
    telemetry = undefined;
    server = undefined;
  });

  it('broadcasts WAF, adaptive throttle, and rate-limit metrics', async () => {
    server = createServer();
    telemetry = createTelemetry(server, { intervalMs: 250 });
    await new Promise((resolve) => server.listen(0, '127.0.0.1', resolve));
    socket = new WebSocket(`ws://127.0.0.1:${server.address().port}/telemetry`);
    const connected = once(socket, 'open');
    const initialMessage = once(socket, 'message');
    await connected;

    const initial = JSON.parse((await initialMessage)[0].toString());
    expect(initial.type).toBe('metrics');

    telemetry.recordRequest();
    telemetry.recordProxyLatency(18);
    const batchPromise = waitForBatch(socket);
    telemetry.recordWafBlock({
      req: { ip: '192.0.2.44', path: '/login' },
      findings: [{ id: 'sqli', category: 'sql_injection' }],
      score: 5
    });
    telemetry.recordAdaptiveThrottle({
      ip: '192.0.2.44',
      score: 5,
      limits: { capacity: 15, refillRate: 0.25 }
    });
    telemetry.recordRateLimit({ ip: '192.0.2.44', path: '/login' });
    const batch = await batchPromise;
    expect(batch.events.map(({ kind }) => kind)).toEqual([
      'waf_block',
      'adaptive_throttle',
      'rate_limit'
    ]);
    expect(batch.events[0].client).toBe('192.0.2.*');
    expect(batch.events[1].tier).toBe('elevated');
    expect(batch.metrics.blockedBreakdown.sqli).toBe(1);

    const metrics = telemetry.getSnapshot();
    expect(metrics.totalBlocked).toBe(2);
    expect(metrics.blockedBreakdown.rateLimit).toBe(1);
    expect(metrics.averageProxyLatencyMs).toBe(18);
    expect(metrics.activeThrottledIPs).toBe(1);
  });
});
