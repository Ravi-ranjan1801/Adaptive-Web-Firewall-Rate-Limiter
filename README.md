# Adaptive Web Firewall & Distributed Rate Limiter

An Express gateway with request inspection, Redis-backed distributed token
buckets, adaptive per-IP throttling, real-time WebSocket telemetry, and a
single-file monitoring dashboard.

## Architecture

```mermaid
flowchart LR
    C[Clients / k6] -->|HTTP :8080| N[Nginx reverse proxy]
    N -->|least_conn + keepalive| W1[WAF replicas]
    W1 -->|atomic Lua token bucket + anomaly scores| R[(Redis)]
    W1 -->|proxied HTTP| U[Sample upstream API :3000]
    W1 -->|WebSocket /telemetry| D[Dashboard /dashboard]
    H[HorizontalPodAutoscaler] -->|CPU target 60%| W1
    M[metrics-server] --> H
```

The WAF deployment is stateless and scales horizontally. Redis stores shared
rate-limit and anomaly state. The included Redis Kubernetes deployment is a
single persistent instance for a self-contained example; production clusters
should use a highly available managed Redis service with TLS, backups, and
network restrictions.

## Local development

Requirements: Node.js 20+ and Redis 6+.

```powershell
npm ci
Copy-Item .env.example .env
npm start
```

The gateway listens on `http://localhost:3000`; its bundled mock upstream
listens on `http://127.0.0.1:3001`. Open `/dashboard` for telemetry.
`UPSTREAM_URL` can point at another service. Set `START_MOCK_UPSTREAM=false`
when using an external upstream.

## Docker Compose

Docker Compose starts Nginx on host port `8080`, scales WAF replicas behind
Nginx with `least_conn`, and starts Redis 7 plus the sample upstream API on
host port `3000`:

```sh
docker compose up -d --build --scale waf=4
curl -i http://localhost:8080/demo
```

Open [http://localhost:8080/dashboard](http://localhost:8080/dashboard) for the
live dashboard; Nginx forwards WebSocket upgrade traffic. The Compose profile
trusts the Nginx hop and uses a high benchmark-friendly token-bucket
configuration. These settings are only for local load generation: do not
expose this Compose stack to untrusted clients. Set `TRUST_PROXY` to the exact
trusted proxy topology and tune rate limits before deployment.
Nginx uses `least_conn` to balance requests across scaled WAF containers and
maintains upstream keep-alive connections. Node's proxy client also pools up to
256 sockets per upstream protocol. Telemetry events are sent in 250 ms batches.

## Kubernetes deployment

The manifests in [`k8s/`](./k8s/) deploy the WAF, persistent Redis, sample
upstream, internal Services, and an HPA. They use a placeholder image
`ghcr.io/your-org/adaptive-waf:1.0.0`; replace it in
`waf-deployment.yaml` and `upstream-deployment.yaml` with the image you build
and publish:

```sh
docker build -t ghcr.io/your-org/adaptive-waf:1.0.0 .
docker push ghcr.io/your-org/adaptive-waf:1.0.0
kubectl apply -f k8s/namespace.yaml
kubectl -n adaptive-waf create secret generic redis-auth \
  --from-literal=password="$(openssl rand -hex 32)"
kubectl apply -f k8s/
kubectl -n adaptive-waf rollout status deployment/waf
kubectl -n adaptive-waf get hpa,pods,services
```

The Redis password is provided as a Kubernetes Secret and is not committed to
the repository. Configure a default StorageClass or adjust the Redis PVC size
and storage class for your cluster.

The HPA scales the WAF from 2 to 6 replicas at 60% average CPU utilization.
Kubernetes `metrics-server` must be installed and reporting pod CPU metrics
for autoscaling to work. The WAF container requests `250m` CPU and `256Mi`
memory and is limited to `1` CPU and `512Mi`; the HPA percentage is based on
the CPU request. For public access, add your own Ingress, TLS, authentication
for `/dashboard`, and a trusted proxy setting. The sample manifests expose the
WAF only through a ClusterIP Service.

## Benchmarks & Performance

The benchmark runner uses Docker Compose to start the local stack and a
temporary k6 container. It sends constant-arrival-rate benign traffic and a
separate attacker burst to verify WAF blocks and adaptive rate limiting:

```sh
bash benchmarks/run_benchmark.sh
```

### Verified benchmark run

![k6 Load Test Benchmark](docs/benchmark.png)

| Metric | Verified result |
| --- | ---: |
| Target throughput | `1,550 RPS` |
| Observed throughput | `1,547.4 RPS` |
| p95 WAF latency overhead | `6.619 ms` (`< 7 ms`) |
| Normal request success | `100%` |
| Malicious attack block accuracy | `100%` |
| WAF replicas | `4` behind Nginx |

Default run: 1,520 requests/second for 30 seconds across four WAF replicas,
with 400 preallocated and 1,000 maximum virtual users. Normal traffic uses a
distinct synthetic client IP per VU; a separate attacker at `192.168.99.10`
verifies WAF `403` responses and adaptive `429` responses. The following
variables can tune the run:

| Variable | Default | Description |
| --- | ---: | --- |
| `TARGET_RPS` | `1520` | Constant request arrival rate per second |
| `DURATION` | `30s` | Test duration |
| `PREALLOCATED_VUS` | `400` | Initially allocated virtual users |
| `MAX_VUS` | `1000` | Maximum virtual users |
| `TARGET_URL` | `http://nginx:80` | Nginx URL from the benchmark container |
| `WAF_REPLICAS` | `4` | WAF containers started by the benchmark runner |
| `START_COMPOSE` | `true` | Start the local stack; set `false` to test an existing deployment |

For the local benchmark only, the runner configures the WAF to trust the
synthetic forwarded IP plus Nginx (`WAF_TRUST_PROXY=2`) so the k6 virtual
clients exercise independent per-IP buckets. This setting is not suitable for
an exposed deployment; use only the trusted proxy hop count for your actual
network path.

To load-test a reachable Kubernetes Service/Ingress instead of the local
Compose stack, set `START_COMPOSE=false` and point `TARGET_URL` at that address.
The benchmark container must be able to route to the supplied URL.

The k6 script prints observed throughput, p95 WAF processing overhead, and
block accuracy. Its thresholds are gates, not claimed benchmark results:

| Metric | Target |
| --- | ---: |
| Completed throughput | `> 1,500 RPS` |
| WAF processing overhead, p95 | `< 7 ms` |
| Normal request success | `> 99%` |
| WAF attack block accuracy | `> 99%` |
| Dropped k6 iterations | `0` |

WAF overhead is measured from gateway ingress through body parsing, inspection,
anomaly lookup, and rate-limit decision, excluding the upstream network
round-trip. It is returned in `X-WAF-Overhead-Ms`. Results depend on the host,
container runtime, Redis placement, and upstream; use a representative
environment before treating them as capacity guarantees. The runner leaves
the Compose stack running; stop it with `docker compose down`.

## CI

GitHub Actions runs the automated test suite and dependency audit, then builds
the production Docker image on pushes and pull requests. The workflow does not
publish or deploy an image; configure registry credentials and a deployment
environment separately if you want continuous delivery.

```sh
npm ci
npm test
```

Redis Lua concurrency and anomaly-expiry integration cases run when
`REDIS_TEST_URL` points to a disposable Redis instance. They are skipped when
it is unset; WAF, WebSocket, proxy, and timing tests run without Redis.
