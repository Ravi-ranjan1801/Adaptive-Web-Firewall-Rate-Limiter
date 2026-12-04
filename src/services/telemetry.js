import { WebSocketServer, WebSocket } from 'ws';

const BREAKDOWN_KEYS = ['sqli', 'xss', 'bot', 'rateLimit', 'other'];

function categoryKey(category) {
  if (category === 'sql_injection') return 'sqli';
  if (category === 'cross_site_scripting') return 'xss';
  if (category === 'bot_scanner' || category === 'bot_signal' || category === 'scanner_probe') {
    return 'bot';
  }
  return 'other';
}

function maskedAddress(ip) {
  const address = String(ip ?? 'unknown');
  if (address.includes(':')) return `${address.split(':').slice(0, 3).join(':')}:****`;
  const octets = address.split('.');
  return octets.length === 4 ? `${octets.slice(0, 3).join('.')}.*` : 'unknown';
}

export function createTelemetry(server, {
  intervalMs = 1000,
  activeTtlMs = 15 * 60 * 1000,
  now = Date.now,
  logger = console
} = {}) {
  if (!server) throw new TypeError('An HTTP server is required for telemetry');

  const wss = new WebSocketServer({
    server,
    path: '/telemetry',
    perMessageDeflate: false,
    maxPayload: 1024
  });
  const blockedBreakdown = Object.fromEntries(BREAKDOWN_KEYS.map((key) => [key, 0]));
  const activeIps = new Map();
  const latencySamples = [];
  let totalBlocked = 0;
  let requestsSinceTick = 0;
  let lastTick = now();
  let totalRps = 0;
  let closed = false;

  function pruneActiveIps() {
    const time = now();
    for (const [ip, active] of activeIps) {
      if (active.expiresAt <= time) activeIps.delete(ip);
    }
  }

  function snapshot() {
    pruneActiveIps();
    const averageLatency = latencySamples.length
      ? latencySamples.reduce((sum, latency) => sum + latency, 0) / latencySamples.length
      : 0;
    return {
      type: 'metrics',
      timestamp: new Date(now()).toISOString(),
      totalRps: Number(totalRps.toFixed(2)),
      totalBlocked,
      blockedBreakdown: { ...blockedBreakdown },
      averageProxyLatencyMs: Number(averageLatency.toFixed(2)),
      activeThrottledIPs: activeIps.size
    };
  }

  function broadcast(message) {
    if (closed) return;
    const serialized = JSON.stringify(message);
    for (const client of wss.clients) {
      if (client.readyState !== WebSocket.OPEN) continue;
      try {
        client.send(serialized);
      } catch (error) {
        logger.warn?.('Unable to deliver telemetry to a WebSocket client', {
          error: error.message
        });
      }
    }
  }

  function publish(event) {
    broadcast({ type: 'event', event, metrics: snapshot() });
  }

  function markActive(ip, tier) {
    const key = String(ip ?? 'unknown');
    const previous = activeIps.get(key);
    activeIps.set(key, { tier, expiresAt: now() + activeTtlMs });
    return !previous || previous.tier !== tier;
  }

  wss.on('connection', (socket) => {
    socket.on('error', (error) => {
      logger.warn?.('Telemetry WebSocket client error', { error: error.message });
    });
    socket.send(JSON.stringify(snapshot()));
  });

  const interval = setInterval(() => {
    const time = now();
    const elapsed = Math.max(1, time - lastTick);
    totalRps = (requestsSinceTick * 1000) / elapsed;
    requestsSinceTick = 0;
    lastTick = time;
    broadcast(snapshot());
  }, intervalMs);
  interval.unref?.();

  return {
    recordRequest() {
      requestsSinceTick += 1;
    },

    recordProxyLatency(durationMs) {
      if (!Number.isFinite(durationMs) || durationMs < 0) return;
      latencySamples.push(durationMs);
      if (latencySamples.length > 100) latencySamples.shift();
    },

    recordWafBlock({ req, findings, score }) {
      totalBlocked += 1;
      const categories = [...new Set(findings.map(({ category }) => categoryKey(category)))];
      for (const key of categories) blockedBreakdown[key] += 1;
      publish({
        kind: 'waf_block',
        timestamp: new Date(now()).toISOString(),
        client: maskedAddress(req.ip),
        path: req.path,
        score,
        categories,
        ruleIds: findings.map(({ id }) => id)
      });
    },

    recordAdaptiveThrottle({ ip, score, limits }) {
      const tier = score >= 10 ? 'high' : 'elevated';
      if (!markActive(ip, tier)) return;
      publish({
        kind: 'adaptive_throttle',
        timestamp: new Date(now()).toISOString(),
        client: maskedAddress(ip),
        score,
        tier,
        limits
      });
    },

    recordRateLimit({ ip, path }) {
      totalBlocked += 1;
      blockedBreakdown.rateLimit += 1;
      markActive(ip, 'rate_limited');
      publish({
        kind: 'rate_limit',
        timestamp: new Date(now()).toISOString(),
        client: maskedAddress(ip),
        path
      });
    },

    getSnapshot: snapshot,

    close() {
      if (closed) return;
      closed = true;
      clearInterval(interval);
      for (const client of wss.clients) client.terminate();
      wss.close();
    }
  };
}
