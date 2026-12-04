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
  docker compose up --build --detach --wait
fi

export TARGET_URL="${TARGET_URL:-http://waf:8080}"
export TARGET_RPS="${TARGET_RPS:-1500}"
export DURATION="${DURATION:-30s}"
export PREALLOCATED_VUS="${PREALLOCATED_VUS:-500}"
export MAX_VUS="${MAX_VUS:-2500}"

if [[ "${start_compose}" == "true" ]]; then
  docker compose --profile benchmark run --rm benchmark
else
  docker compose --profile benchmark run --rm --no-deps benchmark
fi
