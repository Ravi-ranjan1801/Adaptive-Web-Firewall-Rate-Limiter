import express from 'express';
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
        body: req.body.toString('utf8')
      });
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
      body: '{"message":"hello"}'
    });
    expect(Number(response.headers['x-waf-overhead-ms'])).toBeGreaterThanOrEqual(0);
    expect(telemetry.recordProxyLatency).toHaveBeenCalledOnce();
    expect(telemetry.recordProxyLatency.mock.calls[0][0]).toBeGreaterThanOrEqual(0);
  });
});
