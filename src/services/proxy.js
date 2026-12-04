import http from 'node:http';
import https from 'node:https';
import { performance } from 'node:perf_hooks';
import { getGatewayOverheadMs, setGatewayOverheadHeader } from './requestTiming.js';

const HTTP_AGENT = new http.Agent({ keepAlive: true, maxSockets: 256 });
const HTTPS_AGENT = new https.Agent({ keepAlive: true, maxSockets: 256 });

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

function upstreamRequest({
  target,
  method,
  headers,
  body,
  timeoutMs,
  gatewayOverheadMs,
  req,
  res
}) {
  const transport = target.protocol === 'https:' ? https : http;
  const agent = target.protocol === 'https:' ? HTTPS_AGENT : HTTP_AGENT;

  return new Promise((resolve, reject) => {
    let responseStarted = false;
    const upstream = transport.request(target, {
      method,
      headers,
      agent
    }, (upstreamResponse) => {
      responseStarted = true;
      res.status(upstreamResponse.statusCode ?? 502);
      setGatewayOverheadHeader(req, res, gatewayOverheadMs);
      for (const [name, value] of Object.entries(upstreamResponse.headers)) {
        if (value !== undefined && !HOP_BY_HOP_HEADERS.has(name.toLowerCase())) {
          res.setHeader(name, value);
        }
      }

      if (method === 'HEAD' || upstreamResponse.statusCode === 204 || upstreamResponse.statusCode === 304) {
        upstreamResponse.resume();
        res.end(resolve);
        return;
      }
      upstreamResponse.once('error', reject);
      res.once('finish', resolve);
      res.once('close', resolve);
      upstreamResponse.pipe(res);
    });

    const timeout = setTimeout(() => {
      const error = new Error('Upstream request timed out');
      error.code = 'ETIMEDOUT';
      upstream.destroy(error);
    }, timeoutMs);
    timeout.unref?.();
    upstream.once('error', (error) => {
      clearTimeout(timeout);
      if (!responseStarted) reject(error);
    });
    upstream.once('close', () => clearTimeout(timeout));
    if (req.aborted) {
      upstream.destroy(new Error('Client request was aborted'));
    } else {
      if (!['GET', 'HEAD'].includes(method) && body !== undefined) upstream.write(body);
      upstream.end();
    }
  });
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
    const headers = {};
    for (const [name, value] of Object.entries(req.headers)) {
      if (!HOP_BY_HOP_HEADERS.has(name.toLowerCase()) && value !== undefined) {
        headers[name] = Array.isArray(value) ? value.join(', ') : value;
      }
    }
    headers['x-forwarded-for'] = req.ip;

    const body = requestBody(req);
    if (body !== undefined) headers['content-length'] = String(Buffer.byteLength(body));
    const gatewayOverheadMs = getGatewayOverheadMs(req);

    try {
      return await upstreamRequest({
        target,
        method: req.method,
        headers,
        body,
        timeoutMs,
        gatewayOverheadMs,
        req,
        res
      });
    } catch (error) {
      logger.error?.('Upstream request failed', {
        error: error.message,
        requestId: req.id
      });
      if (res.headersSent) return res.end();
      setGatewayOverheadHeader(req, res, gatewayOverheadMs);
      const timedOut = error.code === 'ETIMEDOUT';
      return res.status(timedOut ? 504 : 502).json({
        error: timedOut ? 'upstream_timeout' : 'upstream_unavailable',
        message: timedOut ? 'Upstream request timed out' : 'Unable to reach upstream service',
        requestId: req.id
      });
    } finally {
      telemetry?.recordProxyLatency(performance.now() - startedAt);
    }
  };
}

