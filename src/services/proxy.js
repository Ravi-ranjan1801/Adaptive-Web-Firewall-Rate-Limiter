import { performance } from 'node:perf_hooks';
import { getGatewayOverheadMs, setGatewayOverheadHeader } from './requestTiming.js';

const HOP_BY_HOP_HEADERS = new Set([
  'connection',
  'keep-alive',
  'proxy-authenticate',
  'proxy-authorization',
  'te',
  'trailer',
  'transfer-encoding',
  'upgrade',
  'host',
  'content-length'
]);

function requestBody(req) {
  if (req.body === undefined) return undefined;
  if (Buffer.isBuffer(req.body)) return req.body;
  if (req.is('application/x-www-form-urlencoded')) {
    return new URLSearchParams(req.body).toString();
  }
  if (req.is('application/json') || req.is('application/*+json')) {
    return JSON.stringify(req.body);
  }
  return Buffer.from(String(req.body));
}

export function createProxyHandler({ upstreamUrl, timeoutMs, telemetry, logger = console }) {
  const baseUrl = new URL(upstreamUrl);

  return async function proxyRequest(req, res) {
    const startedAt = performance.now();
    const requestTarget = new URL(req.originalUrl, 'http://gateway.invalid');
    const target = new URL(baseUrl);
    target.pathname = requestTarget.pathname;
    target.search = requestTarget.search;
    target.hash = '';
    const headers = new Headers();
    for (const [name, value] of Object.entries(req.headers)) {
      if (!HOP_BY_HOP_HEADERS.has(name.toLowerCase()) && value !== undefined) {
        headers.set(name, Array.isArray(value) ? value.join(', ') : value);
      }
    }
    headers.set('x-forwarded-for', req.ip);

    const body = requestBody(req);
    const controller = new AbortController();
    const timeout = setTimeout(() => controller.abort(), timeoutMs);
    timeout.unref?.();
    const gatewayOverheadMs = getGatewayOverheadMs(req);

    try {
      const upstreamResponse = await fetch(target, {
        method: req.method,
        headers,
        body: ['GET', 'HEAD'].includes(req.method) ? undefined : body,
        signal: controller.signal,
        redirect: 'manual'
      });
      res.status(upstreamResponse.status);
      setGatewayOverheadHeader(req, res, gatewayOverheadMs);
      upstreamResponse.headers.forEach((value, name) => {
        if (!HOP_BY_HOP_HEADERS.has(name.toLowerCase())) res.setHeader(name, value);
      });
      if (req.method === 'HEAD' || upstreamResponse.status === 204 || upstreamResponse.status === 304) {
        return res.end();
      }
      return res.send(Buffer.from(await upstreamResponse.arrayBuffer()));
    } catch (error) {
      logger.error?.('Upstream request failed', {
        error: error.message,
        requestId: req.id
      });
      if (res.headersSent) return res.end();
      setGatewayOverheadHeader(req, res, gatewayOverheadMs);
      const timedOut = error.name === 'AbortError';
      return res.status(timedOut ? 504 : 502).json({
        error: timedOut ? 'upstream_timeout' : 'upstream_unavailable',
        message: timedOut ? 'Upstream request timed out' : 'Unable to reach upstream service',
        requestId: req.id
      });
    } finally {
      clearTimeout(timeout);
      telemetry?.recordProxyLatency(performance.now() - startedAt);
    }
  };
}

