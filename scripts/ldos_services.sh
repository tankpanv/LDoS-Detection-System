#!/usr/bin/env bash
# 统一启动 / 停止 / 重启 / 查看状态：ldosdetection-backend、admin-frontend
# 日志：各子目录 logs/dev-stack.log；PID：各子目录 logs/dev-stack.pid
#
# 用法：./scripts/ldos_services.sh start|stop|restart|status
#
set -u

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
ROOT="$(cd "$SCRIPT_DIR/.." && pwd)"

LDOS_BACKEND_PORT="${LDOS_BACKEND_PORT:-8034}"
LDOS_FRONTEND_PORT="${LDOS_FRONTEND_PORT:-3034}"

listen_pids() {
  local port="${1:?}"
  if command -v lsof >/dev/null 2>&1; then
    lsof -t -iTCP:"$port" -sTCP:LISTEN 2>/dev/null | sort -u
    return 0
  fi
  if command -v ss >/dev/null 2>&1; then
    ss -tlnp 2>/dev/null | awk -v p=":$port" '$4 ~ p { print $0 }' | rg -o 'pid=[0-9]+' | rg -o '[0-9]+' | sort -u
    return 0
  fi
  if command -v fuser >/dev/null 2>&1; then
    fuser -n tcp "$port" 2>/dev/null | tr ' ' '\n' | rg '^[0-9]+$' | sort -u
    return 0
  fi
  return 0
}

wait_pids_gone() {
  local pids="$1"
  local _i _any pid
  for _i in $(seq 1 40); do
    _any=
    for pid in $pids; do
      [ -z "${pid:-}" ] && continue
      if kill -0 "$pid" 2>/dev/null; then _any=1; break; fi
    done
    [ -z "${_any:-}" ] && return 0
    sleep 0.25
  done
  return 1
}

kill_pids_graceful_then_force() {
  local pids="$1"
  local pid
  for pid in $pids; do
    [ -z "${pid:-}" ] && continue
    kill -TERM "$pid" 2>/dev/null || true
  done
  if ! wait_pids_gone "$pids"; then
    echo "  部分进程未响应 TERM，发送 KILL..." >&2
    for pid in $pids; do
      [ -z "${pid:-}" ] && continue
      kill -0 "$pid" 2>/dev/null && kill -KILL "$pid" 2>/dev/null || true
    done
    wait_pids_gone "$pids" || true
  fi
}

kill_port_listeners() {
  local port="${1:?}"
  local pids
  pids="$(listen_pids "$port" || true)"
  if [ -n "${pids:-}" ]; then
    echo "  端口 $port 仍有监听，结束进程: $pids"
    kill_pids_graceful_then_force "$pids"
  fi
}

fuser_kill_port() {
  local port="${1:?}"
  if command -v fuser >/dev/null 2>&1; then
    fuser -k -TERM "$port/tcp" 2>/dev/null || true
    sleep 0.5
    if [ -n "$(listen_pids "$port" || true)" ]; then
      fuser -k -KILL "$port/tcp" 2>/dev/null || true
    fi
  fi
}

read_pidfile() {
  local f="$1"
  if [ -f "$f" ]; then
    tr -d '[:space:]' <"$f" || true
  fi
}

start_one_backend() {
  local name="$1" dir="$2" port="$3"
  local log pidfile vpy
  log="$dir/logs/dev-stack.log"
  pidfile="$dir/logs/dev-stack.pid"
  mkdir -p "$dir/logs"

  if p="$(read_pidfile "$pidfile")" && [ -n "${p:-}" ] && kill -0 "$p" 2>/dev/null; then
    echo "[$name] 已在运行 (pid=$p)，跳过"
    return 0
  fi
  if [ -n "$(listen_pids "$port" || true)" ]; then
    echo "[$name] 端口 $port 已被占用，请先执行 stop" >&2
    return 1
  fi

  vpy="$dir/.venv/bin/python"
  if [ ! -x "$vpy" ]; then
    echo "[$name] 未找到可执行 $vpy，请先创建虚拟环境 (python3 -m venv .venv) 并安装依赖" >&2
    return 1
  fi

  rm -f "$pidfile"
  (
    cd "$dir" || exit 1
    set +u
    # shellcheck source=/dev/null
    source ".venv/bin/activate"
    set -u
    export APP_PORT="$port"
    exec "$vpy" -m uvicorn app.main:app --host 0.0.0.0 --port "$port" --reload
  ) >>"$log" 2>&1 &
  echo $! >"$pidfile"
  echo "[$name] 已启动 pid=$(cat "$pidfile") 端口=$port 日志=$log"
}

start_one_frontend() {
  local name="$1" dir="$2" port="$3"
  local log pidfile
  log="$dir/logs/dev-stack.log"
  pidfile="$dir/logs/dev-stack.pid"
  mkdir -p "$dir/logs"

  if p="$(read_pidfile "$pidfile")" && [ -n "${p:-}" ] && kill -0 "$p" 2>/dev/null; then
    echo "[$name] 已在运行 (pid=$p)，跳过"
    return 0
  fi
  if [ -n "$(listen_pids "$port" || true)" ]; then
    echo "[$name] 端口 $port 已被占用，请先执行 stop" >&2
    return 1
  fi

  if [ ! -d "$dir/node_modules" ]; then
    echo "[$name] 未检测到 node_modules，请先在该目录执行 npm install" >&2
    return 1
  fi

  rm -f "$pidfile"
  (
    cd "$dir" || exit 1
    exec npm run dev -- --host 0.0.0.0 --port "$port" --strictPort
  ) >>"$log" 2>&1 &
  echo $! >"$pidfile"
  echo "[$name] 已启动 pid=$(cat "$pidfile") 端口=$port 日志=$log"
}

cmd_start() {
  echo "==> 启动（工作目录: $ROOT）"
  start_one_backend "ldosdetection-backend" "$ROOT/ldosdetection-backend" "$LDOS_BACKEND_PORT" || true
  start_one_frontend "admin-frontend" "$ROOT/admin-frontend" "$LDOS_FRONTEND_PORT" || true
  echo "完成。查看日志：各子项目 logs/dev-stack.log"
}

stop_one() {
  local name="$1" dir="$2" port="$3"
  local pidfile p
  pidfile="$dir/logs/dev-stack.pid"
  echo "[$name] 停止..."
  p="$(read_pidfile "$pidfile")"
  if [ -n "${p:-}" ] && kill -0 "$p" 2>/dev/null; then
    echo "  pid 文件 pid=$p"
    kill_pids_graceful_then_force "$p"
  fi
  rm -f "$pidfile"

  kill_port_listeners "$port"
  fuser_kill_port "$port"

  if command -v pkill >/dev/null 2>&1; then
    case "$name" in
      ldosdetection-backend)
        pkill -TERM -f "uvicorn app.main:app.*${port}" 2>/dev/null || true
        sleep 0.5
        pkill -KILL -f "uvicorn app.main:app.*${port}" 2>/dev/null || true
        ;;
      admin-frontend)
        pkill -TERM -f "vite.*--port ${port}" 2>/dev/null || true
        sleep 0.5
        pkill -KILL -f "vite.*--port ${port}" 2>/dev/null || true
        ;;
    esac
  fi

  if [ -n "$(listen_pids "$port" || true)" ]; then
    echo "[$name] 警告: 端口 $port 仍被占用，请手动检查: lsof -i :$port" >&2
  else
    echo "[$name] 已停止"
  fi
}

cmd_stop() {
  echo "==> 停止"
  stop_one "admin-frontend" "$ROOT/admin-frontend" "$LDOS_FRONTEND_PORT"
  stop_one "ldosdetection-backend" "$ROOT/ldosdetection-backend" "$LDOS_BACKEND_PORT"
  echo "全部已尝试停止。"
}

status_line() {
  local name="$1" dir="$2" port="$3"
  local p pidfile
  pidfile="$dir/logs/dev-stack.pid"
  p="$(read_pidfile "$pidfile")"
  printf "  %-22s port=%s" "$name" "$port"
  if [ -n "${p:-}" ] && kill -0 "$p" 2>/dev/null; then
    printf " pidfile_pid=%s (running)" "$p"
  else
    printf " pidfile_pid=%s" "${p:-none}"
  fi
  if [ -n "$(listen_pids "$port" || true)" ]; then
    echo " LISTEN=$(listen_pids "$port" | tr '\n' ' ')"
  else
    echo " (no listener)"
  fi
}

cmd_status() {
  echo "==> 状态（端口 / pid 文件）"
  status_line "ldosdetection-backend" "$ROOT/ldosdetection-backend" "$LDOS_BACKEND_PORT"
  status_line "admin-frontend" "$ROOT/admin-frontend" "$LDOS_FRONTEND_PORT"
}

cmd_restart() {
  cmd_stop
  sleep 1
  cmd_start
}

usage() {
  echo "用法: $0 start|stop|restart|status"
  echo "环境变量可覆盖端口: LDOS_BACKEND_PORT LDOS_FRONTEND_PORT"
}

main() {
  case "${1:-}" in
    start) cmd_start ;;
    stop) cmd_stop ;;
    restart) cmd_restart ;;
    status) cmd_status ;;
    -h|--help|help) usage ;;
    *)
      usage
      exit 1
      ;;
  esac
}

main "$@"

