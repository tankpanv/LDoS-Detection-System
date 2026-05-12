#!/usr/bin/env bash
set -euo pipefail

KIBANA_URL="${KIBANA_URL:-http://127.0.0.1:5601}"
KIBANA_USER="${KIBANA_USER:-elastic}"
KIBANA_PASSWORD="${KIBANA_PASSWORD:-changeme}"
FILE="${1:-kibana/ldos_dashboard.ndjson}"

if [[ ! -f "${FILE}" ]]; then
  echo "ndjson file not found: ${FILE}" >&2
  exit 1
fi

curl -fsS -u "${KIBANA_USER}:${KIBANA_PASSWORD}" \
  -X POST "${KIBANA_URL}/api/saved_objects/_import?overwrite=true" \
  -H "kbn-xsrf: true" \
  --form "file=@${FILE}"
echo
echo "Import finished. Open Kibana -> Dashboards -> LDoS Overview"

