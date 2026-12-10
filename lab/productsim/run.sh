#!/usr/bin/env bash
# Lifecycle of the productsim fixture, used the way an external product's deploy scripts are
# (the target profile calls it through service.lifecycle; t3's LabManager does not manage it).
#   run.sh start|stop|restart|status secure|flawed
#   run.sh mint-expired secure|flawed      print an expired token signed with the product key
set -euo pipefail
HERE="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
ROOT="$(cd "$HERE/../.." && pwd)"
PY="$ROOT/.venv/bin/python"
ACTION="${1:-status}"
MODE="${2:-secure}"
case "$MODE" in
  secure) PORT="${PS_PORT:-8085}" ;;
  flawed) PORT="${PS_PORT:-8086}" ;;
  *) echo "mode must be secure or flawed" >&2; exit 2 ;;
esac
STATE="$ROOT/lab/runtime/productsim/$MODE"
PIDF="$STATE/server.pid"
mkdir -p "$STATE"

running() {
  [ -f "$PIDF" ] || return 1
  local pid; pid="$(cat "$PIDF")"
  kill -0 "$pid" 2>/dev/null || return 1
  # the pid must still be our uvicorn (pids are reused after a reboot)
  tr '\0' ' ' < "/proc/$pid/cmdline" 2>/dev/null | grep -q "uvicorn app:app.*--port $PORT"
}

healthy() { curl -sk --max-time 1 -o /dev/null -w '%{http_code}' "https://127.0.0.1:$PORT/healthz" 2>/dev/null | grep -q 200; }

start() {
  if running; then echo "productsim-$MODE already running (pid $(cat "$PIDF"))"; return 0; fi
  T3_ROOT="$ROOT" "$PY" -c "from t3agent.lab.tls import ensure_certs; ensure_certs()" >/dev/null
  cd "$ROOT"
  PS_MODE="$MODE" PS_STATE_DIR="$STATE" PYTHONDONTWRITEBYTECODE=1 PYTHONUNBUFFERED=1 \
    setsid "$PY" -m uvicorn app:app --app-dir "$HERE" --host 127.0.0.1 --port "$PORT" \
    --ssl-certfile "$ROOT/lab/runtime/tls/server.pem" --ssl-keyfile "$ROOT/lab/runtime/tls/server.key" \
    --log-level warning >>"$STATE/stdout.log" 2>&1 < /dev/null &
  echo $! > "$PIDF"
  for _ in $(seq 1 80); do
    if healthy; then echo "productsim-$MODE up on https://localhost:$PORT (pid $(cat "$PIDF"))"; return 0; fi
    sleep 0.25
  done
  echo "productsim-$MODE did not become healthy" >&2; tail -20 "$STATE/stdout.log" >&2; return 1
}

stop() {
  if running; then
    local pid; pid="$(cat "$PIDF")"
    kill "$pid" 2>/dev/null || true
    for _ in $(seq 1 50); do kill -0 "$pid" 2>/dev/null || break; sleep 0.1; done
    kill -9 "$pid" 2>/dev/null || true
  fi
  rm -f "$PIDF"
  echo "productsim-$MODE stopped"
}

case "$ACTION" in
  start) start ;;
  stop) stop ;;
  restart) stop; start ;;
  status) if running && healthy; then echo "productsim-$MODE running (pid $(cat "$PIDF")) https://localhost:$PORT"; else echo "productsim-$MODE not running"; exit 1; fi ;;
  mint-expired) PS_MODE="$MODE" PS_STATE_DIR="$STATE" "$PY" "$HERE/mint_expired.py" ;;
  *) echo "usage: run.sh start|stop|restart|status|mint-expired secure|flawed" >&2; exit 2 ;;
esac
