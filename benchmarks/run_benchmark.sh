#!/usr/bin/env bash
set -euo pipefail

if ! command -v docker >/dev/null 2>&1; then
  echo "docker is required to start the benchmark stack" >&2
  exit 127
fi
script_dir="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
project_dir="$(cd "${script_dir}/.." && pwd)"
cd "${project_dir}"

start_compose="${START_COMPOSE:-true}"
if [[ "${start_compose}" == "true" ]]; then
  export WAF_TRUST_PROXY="${WAF_TRUST_PROXY:-2}"
  docker compose up --build --detach --wait --scale "waf=${WAF_REPLICAS:-4}"
fi

export TARGET_URL="${TARGET_URL:-http://nginx:80}"
export TARGET_RPS="${TARGET_RPS:-1520}"
export DURATION="${DURATION:-30s}"
export PREALLOCATED_VUS="${PREALLOCATED_VUS:-400}"
export MAX_VUS="${MAX_VUS:-1000}"
export WAF_REPLICAS="${WAF_REPLICAS:-4}"

docker compose --profile benchmark run --rm --no-deps benchmark
