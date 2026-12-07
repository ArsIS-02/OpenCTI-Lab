#!/usr/bin/env bash
set -euo pipefail
OPENCTI_DIR="${OPENCTI_DIR:-/home/redos/opencti}"
cd "$OPENCTI_DIR"
set -a
# shellcheck source=/dev/null
. "$OPENCTI_DIR/.env"
set +a
PROJECT_NAME="${COMPOSE_PROJECT_NAME:-opencti}"
OPENSEARCH_CONTAINER="${PROJECT_NAME}_opensearch_1"
OPENCTI_PORT_NUMBER="${OPENCTI_PORT##*:}"
OPENCTI_UI_URL="${OPENCTI_UI_URL:-http://127.0.0.1:${OPENCTI_PORT_NUMBER}/login}"

podman-compose up -d redis opensearch minio rabbitmq
ready=0
for i in $(seq 1 120); do
  if podman exec "$OPENSEARCH_CONTAINER" sh -c \
      'curl -fsS -m 5 --cacert /usr/share/opensearch/config/security/root-ca.pem -u "admin:$OPENSEARCH_ADMIN_PASSWORD" https://localhost:9200' \
      >/dev/null 2>&1; then
    ready=1
    break
  fi
  echo "opensearch wait $i"
  sleep 10
done
[[ "$ready" == 1 ]] || { echo OPENSEARCH_NOT_READY; exit 1; }

podman-compose up -d --no-deps opencti
ready=0
for i in $(seq 1 120); do
  code=$(curl -s -o /dev/null -w '%{http_code}' -m 5 "$OPENCTI_UI_URL" || true)
  echo "ui $i: $code"
  [[ "$code" == 200 ]] && { ready=1; break; }
  sleep 10
done
[[ "$ready" == 1 ]] || { echo OPENCTI_UI_NOT_READY; exit 1; }

if [[ "${OPENCTI_START_WORKERS:-1}" == 1 ]]; then
  podman-compose up -d worker connector-opencti connector-mitre

  # pycti 7.261204.1 может упасть с KeyError: 'name' только при самом
  # первом создании service account. После повторного запуска токен уже
  # читается через GraphQL вместе с именем, поэтому достаточно точечного restart.
  sleep 15
  for connector in "${PROJECT_NAME}_connector-opencti_1" "${PROJECT_NAME}_connector-mitre_1"; do
    if podman logs --since 5m "$connector" 2>&1 | grep -q "KeyError: 'name'"; then
      echo "Restarting $connector after first-run pycti token initialization"
      podman restart "$connector" || podman start "$connector"
    fi
  done
fi

echo "START_OK ui=$ready"
