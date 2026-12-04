# Adaptive Web Firewall & Distributed Rate Limiter

An Express gateway that inspects inbound requests, applies Redis-backed per-IP
token buckets, and tightens limits for IPs with recent anomaly activity. It
starts a small mock upstream automatically, so the proxy can be tried locally.

## Requirements

- Node.js 20+
- Redis 6+

## Run

```powershell
npm install
Copy-Item .env.example .env
npm start
```

The gateway listens on `http://localhost:3000`; the mock upstream listens on
`http://127.0.0.1:3001`. Requests to the gateway are proxied to the upstream,
except `GET /healthz`. For example:

```powershell
Invoke-RestMethod -Uri http://localhost:3000/demo -Method Post `
  -ContentType 'application/json' -Body '{"message":"hello"}'
```

Set `UPSTREAM_URL` to use another HTTP upstream. The bundled mock still starts
on `UPSTREAM_PORT`, but the gateway sends traffic to the configured URL.

## Security behavior

- WAF inspection covers URL paths, query and route parameters, request headers,
  and parsed JSON, form, or raw request bodies. SQLi, XSS, command-injection,
  path-traversal, and scanner indicators contribute to a rule score. Scores at
  or above the blocking threshold return `403` with structured finding metadata.
- Each WAF finding and non-WAF client error contributes to an IP anomaly score.
  Redis expires scores after `ANOMALY_TTL_SECONDS` without further activity.
  Scores of 5 and 10 reduce rate-limit capacity and refill rate.
- The Redis Lua token bucket is atomic across gateway instances. Redis failures
  are logged and temporarily fail open for request availability.
- Open `/dashboard` for live WebSocket metrics and the blocked/adaptive event
  feed. The telemetry stream reports aggregate counts and masked client
  addresses; put the dashboard behind your normal administrative access
  controls before exposing it beyond a trusted network.
- `TRUST_PROXY` defaults to `false`. Set it only to a trusted proxy hop count or
  Express-compatible trusted proxy value; otherwise client IPs may be spoofed.

## Configuration

See [.env.example](.env.example). `RATE_LIMIT_CAPACITY` is the initial bucket
size, and `RATE_LIMIT_REFILL_RATE` is tokens per second. Buckets are scoped by
the IP address reported by Express.

## Test

```powershell
npm test
```

The Redis Lua concurrency and anomaly-TTL integration tests run when
`REDIS_TEST_URL` points to a disposable Redis instance. For example, set it to
`redis://127.0.0.1:6379` before running the suite. Those two integration tests
are skipped when the variable is unset; the WAF, WebSocket, and proxy tests run
without Redis.
