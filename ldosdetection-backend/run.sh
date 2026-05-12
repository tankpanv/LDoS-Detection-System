#!/usr/bin/env bash
set -euo pipefail

cd "$(dirname "$0")"

if ! command -v python3.10 >/dev/null 2>&1; then
  echo "[ldosdetection-backend] 未找到 python3.10，请先安装 Python 3.10" >&2
  exit 1
fi

source .venv/bin/activate
python -m pip install -U pip
pip install -r requirements.txt

export APP_PORT="${APP_PORT:-8034}"
uvicorn app.main:app --host "${APP_HOST:-0.0.0.0}" --port "${APP_PORT}" --reload

