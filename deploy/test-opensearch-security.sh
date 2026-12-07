#!/usr/bin/env bash
set -euo pipefail
umask 077

BACKUP_DIR="${1:-}"
NEXT_DIR="${2:-/home/redos/opencti/security-next}"
EXPECTED_OPENCTI_COUNT="${3:-}"
if [[ -z "$BACKUP_DIR" || -z "$EXPECTED_OPENCTI_COUNT" ]]; then
  echo "Usage: $0 BACKUP_DIR [NEXT_DIR] EXPECTED_OPENCTI_COUNT" >&2
  exit 1
fi
TEST_DIR=/home/redos/opencti-security-test
PROJECT=openctisec
CONTAINERS=(
  openctisec_opencti_1 openctisec_worker_1
  openctisec_connector-opencti_1 openctisec_connector-mitre_1
  openctisec_redis_1 openctisec_opensearch_1
  openctisec_minio_1 openctisec_rabbitmq_1
)
VOLUMES=(openctisec_esdata openctisec_s3data openctisec_redisdata openctisec_amqpdata)

cleanup() {
  podman rm -f "${CONTAINERS[@]}" >/dev/null 2>&1 || true
  podman volume rm -f "${VOLUMES[@]}" >/dev/null 2>&1 || true
  podman network rm openctisec_default >/dev/null 2>&1 || true
  rm -rf "$TEST_DIR"
}
trap cleanup INT TERM
trap 'if [[ "${SECURITY_TEST_KEEP:-0}" != 1 ]]; then cleanup; fi' EXIT
cleanup

install -d -m 0700 "$TEST_DIR"
cp -a /home/redos/opencti/.env "$TEST_DIR/.env"
cp -a "$NEXT_DIR/docker-compose.yml" "$NEXT_DIR/start-opencti.sh" \
  "$NEXT_DIR/generate-opensearch-security.sh" "$TEST_DIR/"
cp -a "$NEXT_DIR/security" "$TEST_DIR/security-templates"
TEST_OPENCTI_PASSWORD="$(openssl rand -base64 36)" \
TEST_OPENCTI_PORT="$(python3 - <<'PY'
import socket
with socket.socket() as sock:
    sock.bind(("127.0.0.1", 0))
    print(sock.getsockname()[1])
PY
)" python3 - "$TEST_DIR/.env" <<'PY'
import os
from pathlib import Path
import sys
path = Path(sys.argv[1])
values = {}
for line in path.read_text(encoding="utf-8").splitlines():
    if line and not line.startswith("#") and "=" in line:
        key, value = line.split("=", 1)
        values[key] = value
port = os.environ["TEST_OPENCTI_PORT"]
values.update({
    "COMPOSE_PROJECT_NAME": "openctisec",
    "OPENCTI_PORT": port,
    "OPENCTI_BASE_URL": f"http://127.0.0.1:{port}",
    "ELASTIC_MEMORY_SIZE": "1G",
    "NODE_MAX_OLD_SPACE_SIZE": "1024",
    "OPENCTI_START_WORKERS": "0",
    "OPENSEARCH_OPENCTI_PASSWORD": os.environ["TEST_OPENCTI_PASSWORD"],
})
path.write_text("".join(f"{key}={value}\n" for key, value in values.items()), encoding="utf-8")
PY
chmod 0600 "$TEST_DIR/.env"

for name in esdata s3data redisdata amqpdata; do
  volume="openctisec_${name}"
  podman volume create "$volume" >/dev/null
  podman volume import "$volume" "$BACKUP_DIR/volumes/$name.tar.gz" >/dev/null
  echo "test restored $volume"
done

cd "$TEST_DIR"
set -a
# shellcheck source=/dev/null
. "$TEST_DIR/.env"
set +a
OPENCTI_DIR="$TEST_DIR" SECURITY_SOURCE="$TEST_DIR/security-templates" \
  bash "$TEST_DIR/generate-opensearch-security.sh"
podman-compose up -d --no-deps opensearch
ready=0
for i in $(seq 1 90); do
  if podman exec openctisec_opensearch_1 sh -c \
      'curl -fsS -m 5 --cacert /usr/share/opensearch/config/security/root-ca.pem -u "admin:$OPENSEARCH_ADMIN_PASSWORD" https://localhost:9200/_cluster/health' \
      >/dev/null 2>&1; then
    ready=1
    break
  fi
  echo "test secure opensearch wait $i"
  sleep 5
done
if [[ "$ready" != 1 ]]; then
  podman logs --tail 100 openctisec_opensearch_1 >&2 || true
  exit 1
fi

podman exec -w /usr/share/opensearch openctisec_opensearch_1 \
  /usr/share/opensearch/plugins/opensearch-security/tools/securityadmin.sh \
  -cd config/opensearch-security -icl \
  -cacert config/security/root-ca.pem \
  -cert config/security/admin.pem -key config/security/admin-key.pem

request_code() {
  local user="$1"
  local password="$2"
  local url="$3"
  if [[ "$user" == none ]]; then
    podman exec openctisec_opensearch_1 curl -sS -o /dev/null -w '%{http_code}' \
      --cacert /usr/share/opensearch/config/security/root-ca.pem "$url"
  else
    TEST_USER="$user" TEST_PASSWORD="$password" podman exec -e TEST_USER -e TEST_PASSWORD \
      openctisec_opensearch_1 sh -c \
      'curl -sS -o /dev/null -w "%{http_code}" --cacert /usr/share/opensearch/config/security/root-ca.pem -u "$TEST_USER:$TEST_PASSWORD" "$0"' "$url"
  fi
}

unauth="$(request_code none '' https://localhost:9200/_count)"
wrong="$(request_code opencti wrong-password https://localhost:9200/_count)"
admin="$(request_code admin "$OPENSEARCH_ADMIN_PASSWORD" https://localhost:9200/_count)"
opencti="$(request_code opencti "$OPENSEARCH_OPENCTI_PASSWORD" 'https://localhost:9200/opencti_*/_count')"
forbidden="$(request_code opencti "$OPENSEARCH_OPENCTI_PASSWORD" https://localhost:9200/_plugins/_security/api/internalusers)"
[[ "$unauth" == 401 && "$wrong" == 401 && "$admin" == 200 && \
   "$opencti" == 200 && "$forbidden" == 403 ]] || {
  echo "Unexpected codes: unauth=$unauth wrong=$wrong admin=$admin opencti=$opencti forbidden=$forbidden" >&2
  exit 1
}
printf 'SECURITY_HTTP_CODES unauth=%s wrong=%s admin=%s opencti=%s forbidden=%s\n' \
  "$unauth" "$wrong" "$admin" "$opencti" "$forbidden"

podman exec openctisec_opensearch_1 sh -c \
  'curl -fsS --cacert /usr/share/opensearch/config/security/root-ca.pem -u "opencti:$OPENSEARCH_OPENCTI_PASSWORD" "https://localhost:9200/opencti_*/_count"' \
  > /tmp/openctisec-count.json
python3 - /tmp/openctisec-count.json "$EXPECTED_OPENCTI_COUNT" <<'PY'
import json
import sys
actual = json.load(open(sys.argv[1]))["count"]
expected = int(sys.argv[2])
print(f"SECURITY_RESTORED_OPENCTI expected={expected} restored={actual}")
if actual != expected:
    raise SystemExit("Restored OpenCTI document count differs")
PY
rm -f /tmp/openctisec-count.json
if [[ "${SECURITY_TEST_STORAGE_ONLY:-0}" == 1 ]]; then
  [[ "${SECURITY_TEST_KEEP:-0}" == 1 ]] || {
    echo "SECURITY_TEST_STORAGE_ONLY requires SECURITY_TEST_KEEP=1" >&2
    exit 1
  }
  printf 'SECURITY_FIXTURE_STORAGE_OK\n'
  exit 0
fi

OPENCTI_DIR="$TEST_DIR" OPENCTI_START_WORKERS=0 bash "$TEST_DIR/start-opencti.sh"
ui="$(curl -sS -o /dev/null -w '%{http_code}' -m 20 "http://127.0.0.1:${OPENCTI_PORT}/login")"
[[ "$ui" == 200 ]] || { echo "Test OpenCTI UI failed: $ui" >&2; exit 1; }
if podman logs --since 15m openctisec_opencti_1 2>&1 | \
    grep -E 'security_exception|no permissions for' >/tmp/openctisec-permission-errors.log; then
  cat /tmp/openctisec-permission-errors.log >&2
  exit 1
fi
rm -f /tmp/openctisec-permission-errors.log
printf 'SECURITY_OPENCTI_UI %s\n' "$ui"
printf 'SECURITY_FIXTURE_OK\n'
