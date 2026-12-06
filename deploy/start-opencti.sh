#!/usr/bin/env bash
set -euo pipefail
cd /home/redos/opencti
podman-compose up -d redis opensearch minio rabbitmq
ready=0
for i in $(seq 1 120); do
  if podman exec opencti_opensearch_1 curl -fsS -m 5 http://localhost:9200 >/dev/null 2>&1; then ready=1; break; fi
  echo "opensearch wait $i"; sleep 10
done
[ "$ready" = 1 ] || { echo OPENSEARCH_NOT_READY; exit 1; }
podman-compose up -d opencti
ready=0
for i in $(seq 1 120); do
  code=$(curl -s -o /dev/null -w '%{http_code}' -m 5 http://127.0.0.1:8888/login || true)
  echo "ui $i: $code"
  [ "$code" = 200 ] && { ready=1; break; }
  sleep 10
done
podman-compose up -d worker connector-opencti connector-mitre
echo "START_OK ui=$ready"
