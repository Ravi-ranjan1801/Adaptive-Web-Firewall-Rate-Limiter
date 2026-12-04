import { randomUUID } from 'node:crypto';
import { createServer } from 'node:http';
import { fileURLToPath } from 'node:url';
import express from 'express';
import Redis from 'ioredis';
import { config } from './config/index.js';
import { createRateLimiter } from './middleware/rateLimiter.js';
import { createWafMiddleware } from './middleware/waf.js';
import { AnomalyScorer } from './services/anomalyScorer.js';
import { createMockUpstream } from './services/mockUpstream.js';
import { createProxyHandler } from './services/proxy.js';
import { markGatewayRequestStart } from './services/requestTiming.js';
import { createTelemetry } from './services/telemetry.js';

const logger = console;
const redis = new Redis(config.redisUrl, {
  connectTimeout: 1000,
  enableAutoPipelining: true,
  enableOfflineQueue: false,
  maxRetriesPerRequest: 1,
  retryStrategy(attempt) {
    return Math.min(attempt * 250, 5000);
  }
});

redis.on('error', (error) => {
  logger.warn('Redis connection error', { error: error.message });
});

const anomalyScorer = new AnomalyScorer(redis, {
  ttlSeconds: config.anomalyTtlSeconds
});
const upstream = config.startMockUpstream ? createMockUpstream() : null;
const gateway = express();
gateway.disable('x-powered-by');
gateway.set('trust proxy', config.trustProxy);
const gatewayServer = createServer(gateway);
const telemetry = createTelemetry(gatewayServer, {
  activeTtlMs: config.anomalyTtlSeconds * 1000,
  logger
});

gateway.use((req, res, next) => {
  req.id = randomUUID();
  markGatewayRequestStart(req);
  telemetry.recordRequest();
  res.set('X-Request-Id', req.id);
  res.on('finish', () => {
    if (res.statusCode >= 400 && res.statusCode < 500 && !req.wafThreat && !req.rateLimited) {
      anomalyScorer.record(req.ip, 1, 'client_error').catch((error) => {
        logger.error('Unable to persist 4xx anomaly score', {
          error: error.message,
          ip: req.ip,
          requestId: req.id
        });
      });
    }
  });
  next();
});

gateway.get('/healthz', (_req, res) => {
  res.json({ status: 'ok', redis: redis.status === 'ready' ? 'ready' : 'unavailable' });
});
gateway.get('/dashboard', (_req, res) => {
  res.sendFile(fileURLToPath(new URL('../public/index.html', import.meta.url)));
});

gateway.use(express.json({ limit: config.bodyLimit }));
gateway.use(express.urlencoded({ extended: false, limit: config.bodyLimit }));
gateway.use(express.raw({ type: '*/*', limit: config.bodyLimit }));
gateway.use(createWafMiddleware({ anomalyScorer, telemetry, logger }));
gateway.use(createRateLimiter({
  redis,
  anomalyScorer,
  telemetry,
  limits: config.rateLimit,
  logger
}));
gateway.use(createProxyHandler({
  upstreamUrl: config.upstreamUrl,
  timeoutMs: config.upstreamTimeoutMs,
  telemetry,
  logger
}));
gateway.use((error, _req, res, _next) => {
  logger.error('Gateway request parsing failed', { error: error.message });
  if (res.headersSent) return res.end();
  const status = error.statusCode >= 400 && error.statusCode < 500 ? error.statusCode : 400;
  return res.status(status).json({
    error: status === 413 ? 'payload_too_large' : 'invalid_request',
    message: status === 413 ? 'Request body is too large' : 'Request could not be parsed'
  });
});

async function start() {
  let upstreamServer;
  if (upstream) {
    upstreamServer = await new Promise((resolve, reject) => {
      const server = upstream.listen(config.upstreamPort, '0.0.0.0', () => resolve(server));
      server.once('error', reject);
    });
    logger.info(`Mock upstream listening on port ${config.upstreamPort}`);
  }
  await new Promise((resolve, reject) => {
    gatewayServer.once('error', reject);
    gatewayServer.listen(config.port, '0.0.0.0', resolve);
  });
  logger.info(`WAF gateway listening on port ${config.port}`);

  let shuttingDown = false;
  const shutdown = () => {
    if (shuttingDown) return;
    shuttingDown = true;
    gatewayServer.close();
    upstreamServer?.close();
    telemetry.close();
    redis.quit().catch((error) => {
      logger.warn('Redis shutdown error', { error: error.message });
      redis.disconnect();
    });
  };
  process.once('SIGINT', shutdown);
  process.once('SIGTERM', shutdown);
}

start().catch((error) => {
  logger.error('Failed to start WAF gateway', { error: error.message });
  redis.disconnect();
  process.exitCode = 1;
});
