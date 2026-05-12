#!/usr/bin/env bash
# thin wrapper; same args as defense_link.py
set -euo pipefail
ROOT="$(cd "$(dirname "$0")/.." && pwd)"
exec python3 "${ROOT}/scripts/defense_link.py" "$@"
