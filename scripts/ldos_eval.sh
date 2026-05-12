#!/usr/bin/env bash
# 本地一键运行评测（基于 manifest.jsonl 批量 PCAP + label）
#
# 用法：
#   ./scripts/ldos_eval.sh run
#   ./scripts/ldos_eval.sh run --api http://127.0.0.1:8034 --manifest data/eval/manifest.jsonl
#
set -euo pipefail

API="http://127.0.0.1:8034"
MANIFEST=""

if [ "${1:-}" = "run" ]; then
  shift
else
  echo "用法: $0 run [--api URL] [--manifest PATH]"
  exit 1
fi

while [ $# -gt 0 ]; do
  case "$1" in
    --api) API="${2:?}"; shift 2 ;;
    --manifest) MANIFEST="${2:?}"; shift 2 ;;
    *) echo "未知参数: $1" >&2; exit 1 ;;
  esac
done

body="{}"
if [ -n "${MANIFEST:-}" ]; then
  body="$(python3 -c 'import json,sys; print(json.dumps({"manifest_path": sys.argv[1]}))' "$MANIFEST")"
fi

echo "==> POST ${API}/eval/run"
resp="$(curl -sS -X POST "${API}/eval/run" -H 'content-type: application/json' -d "$body")"
echo "$resp" | python3 - <<'PY'
import json,sys
d=json.load(sys.stdin)
m=d["metrics"]
print(f"total={m['total']} tp={m['tp']} tn={m['tn']} fp={m['fp']} fn={m['fn']}")
print(f"accuracy={m['accuracy']:.3f} recall={m['recall']:.3f} fpr={m['false_positive_rate']:.3f} avg_ms={m['avg_detection_ms']:.1f}")
PY
echo
echo "报告已保存（后端）: ldosdetection-backend/data/logs/eval_report.json"

