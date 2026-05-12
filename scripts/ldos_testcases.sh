#!/usr/bin/env bash
# 本地一键生成并运行后端“合成PCAP测试用例”
#
# 用法：
#   ./scripts/ldos_testcases.sh run
#   ./scripts/ldos_testcases.sh run --api http://127.0.0.1:8034
#
set -euo pipefail

API="http://127.0.0.1:8034"

if [ "${1:-}" = "run" ]; then
  shift
else
  echo "用法: $0 run [--api http://127.0.0.1:8034]"
  exit 1
fi

while [ $# -gt 0 ]; do
  case "$1" in
    --api)
      API="${2:?missing api url}"
      shift 2
      ;;
    *)
      echo "未知参数: $1" >&2
      exit 1
      ;;
  esac
done

echo "==> 调用测试套件: POST ${API}/test/run"
resp="$(curl -sS -X POST "${API}/test/run")"
echo "$resp" | python3 -c 'import json,sys; d=json.load(sys.stdin); print(f"total={d['"'"'total'"'"']} passed={d['"'"'passed'"'"']} failed={d['"'"'failed'"'"']} skipped={d['"'"'skipped'"'"']}")'
echo
echo "详情已保存（后端）: ldosdetection-backend/data/logs/test_suite.json"

