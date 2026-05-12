#!/usr/bin/env bash
set -euo pipefail

API="http://127.0.0.1:8034"
DATASET_DIR=""
MANIFEST_PATH="data/eval/manifest.cicids2017.jsonl"

usage() {
  cat <<'EOF'
Usage:
  scripts/ldos_import_cicids.sh --dataset /abs/path/to/CICIDS2017 [--api http://127.0.0.1:8034] [--manifest data/eval/manifest.cicids2017.jsonl]

Examples:
  scripts/ldos_import_cicids.sh --dataset /data/CICIDS2017
  scripts/ldos_import_cicids.sh --dataset /data/CICIDS2017 --manifest data/eval/manifest.real.jsonl
EOF
}

while [[ $# -gt 0 ]]; do
  case "$1" in
    --api)
      API="$2"
      shift 2
      ;;
    --dataset)
      DATASET_DIR="$2"
      shift 2
      ;;
    --manifest)
      MANIFEST_PATH="$2"
      shift 2
      ;;
    -h|--help)
      usage
      exit 0
      ;;
    *)
      echo "Unknown arg: $1" >&2
      usage
      exit 1
      ;;
  esac
done

if [[ -z "${DATASET_DIR}" ]]; then
  echo "--dataset is required" >&2
  usage
  exit 1
fi

curl -fsS -X POST "${API}/eval/import/cicids" \
  -H "content-type: application/json" \
  -d "$(printf '{"dataset_dir":"%s","manifest_path":"%s"}' "${DATASET_DIR}" "${MANIFEST_PATH}")"
echo

