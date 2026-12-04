import { performance } from 'node:perf_hooks';

export function markGatewayRequestStart(req) {
  req.gatewayStartedAt = performance.now();
}

export function getGatewayOverheadMs(req) {
  if (!Number.isFinite(req.gatewayStartedAt)) return undefined;
  return Math.max(0, performance.now() - req.gatewayStartedAt);
}

export function setGatewayOverheadHeader(req, res, durationMs = getGatewayOverheadMs(req)) {
  if (Number.isFinite(durationMs)) {
    res.set('X-WAF-Overhead-Ms', durationMs.toFixed(3));
  }
}
