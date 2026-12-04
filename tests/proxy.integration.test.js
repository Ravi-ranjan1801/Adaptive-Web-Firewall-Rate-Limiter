import express from 'express';
import { performance } from 'node:perf_hooks';
import request from 'supertest';
import { afterAll, beforeAll, describe, expect, it, vi } from 'vitest';
import { createProxyHandler } from '../src/services/proxy.js';
import { markGatewayRequestStart } from '../src/services/requestTiming.js';

describe('upstream proxy', () => {
  let upstreamServer;
  let upstreamUrl;
  let telemetry;

  beforeAll(async () => {
    const upstream = express();
    upstream.use(express.raw({ type: '*/*' }));
    upstream.all('/forward', (req, res) => {
      res.json({
        method: req.method,
        path: req.originalUrl,
        body: req.body.toString('utf8'),
        socket: req.socket.remotePort
      });
    });
    upstream.get('/slow', (_req, res) => {
      setTimeout(() => res.end('slow response'), 100);
    });
    upstreamServer = await new Promise((resolve) => {
      const server = upstream.listen(0, '127.0.0.1', () => resolve(server));
    });
    upstreamUrl = `http://127.0.0.1:${upstreamServer.address().port}`;

    telemetry = { recordProxyLatency: vi.fn() };
  });

  afterAll(async () => {
    if (upstreamServer) await new Promise((resolve) => upstreamServer.close(resolve));
  });

  it('forwards method, path, query, and parsed JSON body', async () => {
    const gateway = express();
    gateway.use((req, _res, next) => {
      markGatewayRequestStart(req);
      next();
    });
    gateway.use(express.json());
    gateway.use(createProxyHandler({
      upstreamUrl,
      timeoutMs: 2000,
      telemetry,
      logger: { error: vi.fn() }
    }));

    const response = await request(gateway)
      .post('/forward?source=test')
      .send({ message: 'hello' })
      .expect(200);

    expect(response.body).toEqual({
      method: 'POST',
      path: '/forward?source=test',
      body: '{"message":"hello"}',
      socket: expect.any(Number)
    });
    expect(Number(response.headers['x-waf-overhead-ms'])).toBeGreaterThanOrEqual(0);
    expect(telemetry.recordProxyLatency).toHaveBeenCalledOnce();
    expect(telemetry.recordProxyLatency.mock.calls[0][0]).toBeGreaterThanOrEqual(0);
  });

  it('reuses the upstream TCP connection across requests', async () => {
    const gateway = express();
    gateway.use(express.json());
    gateway.use(createProxyHandler({
      upstreamUrl,
      timeoutMs: 2000,
      logger: { error: vi.fn() }
    }));

    const first = await request(gateway).post('/forward').send({ n: 1 }).expect(200);
    const second = await request(gateway).post('/forward').send({ n: 2 }).expect(200);
    expect(second.body.socket).toBe(first.body.socket);
  });

  it('reports gateway overhead without including upstream latency', async () => {
    const gateway = express();
    gateway.use((req, _res, next) => {
      markGatewayRequestStart(req);
      next();
    });
    gateway.use(createProxyHandler({
      upstreamUrl,
      timeoutMs: 2000,
      logger: { error: vi.fn() }
    }));

    const started = performance.now();
    const response = await request(gateway).get('/slow').expect(200);
    const totalDuration = performance.now() - started;
    expect(totalDuration).toBeGreaterThanOrEqual(90);
    expect(Number(response.headers['x-waf-overhead-ms'])).toBeLessThan(50);
  });
});
