#!/usr/bin/env bash
# 一键：导入 CICIDS 目录为 manifest -> /eval/run（需本机已有数据集路径）
set -euo pipefail

API="${API:-http://127.0.0.1:8034}"
DATASET_DIR=""
MANIFEST_PATH=""

usage() {
  cat <<'EOF'
Usage:
  scripts/ldos_cicids_eval_all.sh --dataset /abs/path/to/CICIDS2017 \\
    [--api http://127.0.0.1:8034] [--manifest data/eval/manifest.cicids2017.jsonl]

EOF
}

while [[ $# -gt 0 ]]; do
  case "$1" in
    --api) API="$2"; shift 2 ;;
    --dataset) DATASET_DIR="$2"; shift 2 ;;
    --manifest) MANIFEST_PATH="$2"; shift 2 ;;
    -h|--help) usage; exit 0 ;;
    *) echo "unknown: $1" >&2; usage; exit 1 ;;
  esac
done

if [[ -z "${DATASET_DIR}" ]]; then
  echo "--dataset required" >&2
  usage
  exit 1
fi

export LDOS_IMPORT_DATASET="${DATASET_DIR}"
export LDOS_IMPORT_MANIFEST="${MANIFEST_PATH}"
BODY=$(python3 -c 'import json, os
d = {"dataset_dir": os.environ["LDOS_IMPORT_DATASET"]}
m = os.environ.get("LDOS_IMPORT_MANIFEST", "").strip()
if m:
    d["manifest_path"] = m
print(json.dumps(d))')

IMP=$(curl -fsS -X POST "${API}/eval/import/cicids" -H "content-type: application/json" -d "${BODY}")
MANIFEST=$(python3 -c "import json,sys; print(json.loads(sys.argv[1])['manifest_path'])" "${IMP}")
echo "manifest: ${MANIFEST}"
export LDOS_MANIFEST_PATH="${MANIFEST}"
EVAL_BODY=$(python3 -c 'import json, os; print(json.dumps({"manifest_path": os.environ["LDOS_MANIFEST_PATH"]}))')
curl -fsS -X POST "${API}/eval/run" -H "content-type: application/json" -d "${EVAL_BODY}"
echo
