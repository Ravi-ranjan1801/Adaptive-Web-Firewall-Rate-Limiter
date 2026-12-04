# Adaptive Web Firewall & Distributed Rate Limiter

An Express gateway with request inspection, Redis-backed distributed token
buckets, adaptive per-IP throttling, real-time WebSocket telemetry, and a
single-file monitoring dashboard.

## Architecture

```mermaid
flowchart LR
    C[Clients / k6] -->|HTTP :8080| S[WAF Service]
    S --> W1[WAF replicas]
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

Docker Compose starts the WAF on port `8080`, Redis 7, and the sample upstream
API on port `3000`:

```sh
docker compose up --build --wait
curl -i http://localhost:8080/demo
```

Open [http://localhost:8080/dashboard](http://localhost:8080/dashboard) for the
live dashboard. The Compose profile trusts one forwarded IP hop and uses a
high benchmark-friendly token-bucket configuration. These settings are only
for local load generation: do not expose this Compose stack to untrusted
clients. Set `TRUST_PROXY` to the exact trusted proxy topology and tune rate
limits before deployment.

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

## Load and security benchmark

The benchmark runner uses Docker Compose to start the local stack and a
temporary k6 container. It runs a constant-arrival-rate test with alternating
normal and SQLi requests:

```sh
bash benchmarks/run_benchmark.sh
```

Default run: 1,500 requests/second for 30 seconds, with 500 preallocated and
2,500 maximum virtual users. The following variables can tune the run:

| Variable | Default | Description |
| --- | ---: | --- |
| `TARGET_RPS` | `1500` | Constant request arrival rate per second |
| `DURATION` | `30s` | Test duration |
| `PREALLOCATED_VUS` | `500` | Initially allocated virtual users |
| `MAX_VUS` | `2500` | Maximum virtual users |
| `TARGET_URL` | `http://waf:8080` | Gateway URL from the benchmark container |
| `START_COMPOSE` | `true` | Start the local stack; set `false` to test an existing deployment |

To load-test a reachable Kubernetes Service/Ingress instead of the local
Compose stack, set `START_COMPOSE=false` and point `TARGET_URL` at that address.
The benchmark container must be able to route to the supplied URL.

The k6 script prints observed throughput, p95 WAF processing overhead, and
block accuracy. Its thresholds are gates, not claimed benchmark results:

| Metric | Target |
| --- | ---: |
| Offered load | `>= 1,500 RPS` |
| WAF processing overhead, p95 | `< 2.5 ms` |
| Block accuracy | `> 99%` |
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
