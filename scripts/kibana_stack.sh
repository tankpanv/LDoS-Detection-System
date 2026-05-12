#!/usr/bin/env bash
set -euo pipefail

CMD="${1:-}"
ES_CONTAINER="ldos-elasticsearch"
KB_CONTAINER="ldos-kibana"
ES_PORT="${ES_PORT:-9200}"
KB_PORT="${KB_PORT:-5601}"
ES_PASSWORD="${ES_PASSWORD:-changeme}"

usage() {
  cat <<'EOF'
Usage:
  scripts/kibana_stack.sh start
  scripts/kibana_stack.sh stop
  scripts/kibana_stack.sh status
  scripts/kibana_stack.sh logs

Env (optional):
  ES_PORT=9200
  KB_PORT=5601
  ES_PASSWORD=changeme
EOF
}

need_docker() {
  if ! command -v docker >/dev/null 2>&1; then
    echo "docker not found" >&2
    exit 1
  fi
}

start_stack() {
  need_docker
  docker network inspect ldos-elk >/dev/null 2>&1 || docker network create ldos-elk >/dev/null

  if ! docker ps -a --format '{{.Names}}' | rg "^${ES_CONTAINER}$" >/dev/null; then
    docker run -d \
      --name "${ES_CONTAINER}" \
      --network ldos-elk \
      -p "${ES_PORT}:9200" \
      -e "discovery.type=single-node" \
      -e "xpack.security.enabled=true" \
      -e "ELASTIC_PASSWORD=${ES_PASSWORD}" \
      -e "ES_JAVA_OPTS=-Xms1g -Xmx1g" \
      docker.elastic.co/elasticsearch/elasticsearch:8.14.3 >/dev/null
  else
    docker start "${ES_CONTAINER}" >/dev/null
  fi

  if ! docker ps -a --format '{{.Names}}' | rg "^${KB_CONTAINER}$" >/dev/null; then
    docker run -d \
      --name "${KB_CONTAINER}" \
      --network ldos-elk \
      -p "${KB_PORT}:5601" \
      -e "ELASTICSEARCH_HOSTS=http://${ES_CONTAINER}:9200" \
      -e "ELASTICSEARCH_USERNAME=elastic" \
      -e "ELASTICSEARCH_PASSWORD=${ES_PASSWORD}" \
      docker.elastic.co/kibana/kibana:8.14.3 >/dev/null
  else
    docker start "${KB_CONTAINER}" >/dev/null
  fi

  echo "Elasticsearch: http://127.0.0.1:${ES_PORT}"
  echo "Kibana:        http://127.0.0.1:${KB_PORT}"
}

stop_stack() {
  need_docker
  docker stop "${KB_CONTAINER}" >/dev/null 2>&1 || true
  docker stop "${ES_CONTAINER}" >/dev/null 2>&1 || true
}

status_stack() {
  need_docker
  docker ps --format 'table {{.Names}}\t{{.Status}}\t{{.Ports}}' | awk 'NR==1 || $1=="ldos-elasticsearch" || $1=="ldos-kibana"'
}

logs_stack() {
  need_docker
  echo "=== ${ES_CONTAINER} ==="
  docker logs --tail 60 "${ES_CONTAINER}" 2>&1 || true
  echo "=== ${KB_CONTAINER} ==="
  docker logs --tail 60 "${KB_CONTAINER}" 2>&1 || true
}

case "${CMD}" in
  start) start_stack ;;
  stop) stop_stack ;;
  status) status_stack ;;
  logs) logs_stack ;;
  *) usage; exit 1 ;;
esac

