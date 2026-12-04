import { createServer } from 'node:http';
import { once } from 'node:events';
import WebSocket from 'ws';
import { afterEach, describe, expect, it } from 'vitest';
import { createTelemetry } from '../src/services/telemetry.js';

function waitForEvent(socket, kind) {
  return new Promise((resolve) => {
    const onMessage = (data) => {
      const message = JSON.parse(data.toString());
      if (message.type !== 'event' || message.event.kind !== kind) return;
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
    telemetry = createTelemetry(server, { intervalMs: 20 });
    await new Promise((resolve) => server.listen(0, '127.0.0.1', resolve));
    socket = new WebSocket(`ws://127.0.0.1:${server.address().port}/telemetry`);
    const connected = once(socket, 'open');
    const initialMessage = once(socket, 'message');
    await connected;

    const initial = JSON.parse((await initialMessage)[0].toString());
    expect(initial.type).toBe('metrics');

    telemetry.recordRequest();
    telemetry.recordProxyLatency(18);
    const wafEventPromise = waitForEvent(socket, 'waf_block');
    telemetry.recordWafBlock({
      req: { ip: '192.0.2.44', path: '/login' },
      findings: [{ id: 'sqli', category: 'sql_injection' }],
      score: 5
    });
    const blockedEvent = await wafEventPromise;
    expect(blockedEvent.event.client).toBe('192.0.2.*');
    expect(blockedEvent.metrics.blockedBreakdown.sqli).toBe(1);

    const adaptiveEventPromise = waitForEvent(socket, 'adaptive_throttle');
    telemetry.recordAdaptiveThrottle({
      ip: '192.0.2.44',
      score: 5,
      limits: { capacity: 15, refillRate: 0.25 }
    });
    expect((await adaptiveEventPromise).event.tier).toBe('elevated');

    const rateLimitEventPromise = waitForEvent(socket, 'rate_limit');
    telemetry.recordRateLimit({ ip: '192.0.2.44', path: '/login' });
    expect((await rateLimitEventPromise).event.kind).toBe('rate_limit');

    const metrics = telemetry.getSnapshot();
    expect(metrics.totalBlocked).toBe(2);
    expect(metrics.blockedBreakdown.rateLimit).toBe(1);
    expect(metrics.averageProxyLatencyMs).toBe(18);
    expect(metrics.activeThrottledIPs).toBe(1);
  });
});
