#!/usr/bin/env bash
# Stone Rhino WGE — One-Command Host Production Stack Launcher (`start` | `stop` | `status`)
set -euo pipefail

REPO_ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
RUN_DIR="${WGE_RUN_DIR:-/tmp/wge_live_stack}"
HOST="${WGE_BIND_HOST:-127.0.0.1}"
L2_PORT="${WGE_L2_PORT:-18080}"
GW_PORT="${WGE_GW_PORT:-18091}"
SOC_PORT="${WGE_SOC_PORT:-18090}"
GW_BIN="${WGE_GATEWAY_BIN:-${REPO_ROOT}/build/release/tools/wge_gateway}"

mkdir -p "${RUN_DIR}"

stop_stack() {
  for svc in soc_platform wge_gateway l2_sidecar; do
    pid_file="${RUN_DIR}/${svc}.pid"
    if [[ -f "${pid_file}" ]]; then
      pid="$(cat "${pid_file}")"
      if kill -0 "${pid}" 2>/dev/null; then
        kill "${pid}" 2>/dev/null || true
        wait "${pid}" 2>/dev/null || true
      fi
      rm -f "${pid_file}"
    fi
  done
  echo "[wge-stack] Stopped."
}

status_stack() {
  for svc in l2_sidecar wge_gateway soc_platform; do
    pid_file="${RUN_DIR}/${svc}.pid"
    if [[ -f "${pid_file}" ]] && kill -0 "$(cat "${pid_file}")" 2>/dev/null; then
      echo "[wge-stack] ${svc}: RUNNING (pid=$(cat "${pid_file}"))"
    else
      echo "[wge-stack] ${svc}: STOPPED"
    fi
  done
}

start_stack() {
  if [[ ! -x "${GW_BIN}" ]]; then
    echo "Missing executable ${GW_BIN}; build with: cmake --build build/release --target wge_gateway" >&2
    exit 1
  fi

  stop_stack >/dev/null 2>&1 || true

  nohup python3 "${REPO_ROOT}/tools/l2_sidecar/server.py" \
    --backend onnx --host "${HOST}" --port "${L2_PORT}" \
    >"${RUN_DIR}/l2_sidecar.log" 2>&1 &
  echo $! >"${RUN_DIR}/l2_sidecar.pid"

  for _ in {1..30}; do
    curl -fsS "http://${HOST}:${L2_PORT}/healthz" >/dev/null 2>&1 && break
    sleep 0.2
  done

  nohup "${GW_BIN}" \
    --host "${HOST}" --port "${GW_PORT}" --workers 4 \
    --repo-root "${REPO_ROOT}" \
    --extra-rules "${REPO_ROOT}/deploy/rules/dynamic_l3.conf" \
    --l2-url "http://${HOST}:${L2_PORT}/v1/inspect" \
    --l2-timeout-ms 25 \
    >"${RUN_DIR}/wge_gateway.log" 2>&1 &
  echo $! >"${RUN_DIR}/wge_gateway.pid"

  for _ in {1..40}; do
    curl -fsS "http://${HOST}:${GW_PORT}/healthz" >/dev/null 2>&1 && break
    sleep 0.25
  done

  nohup python3 "${REPO_ROOT}/tools/soc_platform/server.py" \
    --host "${HOST}" --port "${SOC_PORT}" \
    --gateway-url "http://${HOST}:${GW_PORT}" \
    --l2-url "http://${HOST}:${L2_PORT}" \
    >"${RUN_DIR}/soc_platform.log" 2>&1 &
  echo $! >"${RUN_DIR}/soc_platform.pid"

  for _ in {1..30}; do
    curl -fsS "http://${HOST}:${SOC_PORT}/healthz" >/dev/null 2>&1 && break
    sleep 0.2
  done

  echo "[wge-stack] Full production stack online:"
  echo "  - L2 ONNX INT8 Sidecar : http://${HOST}:${L2_PORT}/v1/status"
  echo "  - C++23 WGE Gateway    : http://${HOST}:${GW_PORT}/healthz"
  echo "  - SOC Platform UI      : http://${HOST}:${SOC_PORT}/"
}

case "${1:-start}" in
  start) start_stack ;;
  stop) stop_stack ;;
  status) status_stack ;;
  *)
    echo "Usage: $0 {start|stop|status}" >&2
    exit 1
    ;;
esac
