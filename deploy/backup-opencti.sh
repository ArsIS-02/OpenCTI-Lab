#!/usr/bin/env bash
set -euo pipefail
umask 077

# Консистентная холодная копия. Автоматическое расписание не создаётся.
OPENCTI_DIR="${OPENCTI_DIR:-/home/redos/opencti}"
BACKUP_ROOT="${BACKUP_ROOT:-$OPENCTI_DIR/backups}"
STAMP="$(date +%Y%m%d-%H%M%S)"
DEST="$BACKUP_ROOT/opencti-$STAMP"
COMPOSE_FILE="$OPENCTI_DIR/docker-compose.yml"
START_SCRIPT="$OPENCTI_DIR/start-opencti.sh"
VOLUMES=(esdata s3data redisdata amqpdata)
WRITERS=(opencti_connector-opencti_1 opencti_connector-mitre_1 opencti_worker_1 opencti_opencti_1)
DEPENDENCIES=(opencti_rabbitmq_1 opencti_minio_1 opencti_redis_1 opencti_opensearch_1)
RESTART_REQUIRED=0

if [[ "${1:-}" == "--help" ]]; then
  echo "Usage: $0"
  echo "Creates a cold backup under $BACKUP_ROOT and restarts OpenCTI."
  exit 0
fi
for file in "$COMPOSE_FILE" "$START_SCRIPT" "$OPENCTI_DIR/.env" "$OPENCTI_DIR/rabbitmq.conf"; do
  [[ -f "$file" ]] || { echo "Required file not found: $file" >&2; exit 1; }
done
for command in podman podman-compose gzip tar sha256sum python3 curl; do
  command -v "$command" >/dev/null || { echo "Required command not found: $command" >&2; exit 1; }
done

restart_stack() {
  bash "$START_SCRIPT"
  local code
  code="$(curl -sS -o /dev/null -w '%{http_code}' -m 15 https://opencti.apps.monitoring.test/login)"
  [[ "$code" == 200 ]] || { echo "OpenCTI did not return HTTP 200 after restart: $code" >&2; return 1; }
}

on_exit() {
  local rc=$?
  trap - EXIT
  if [[ "$RESTART_REQUIRED" == 1 ]]; then
    echo "Attempting to restart OpenCTI after backup interruption" >&2
    restart_stack || rc=1
  fi
  exit "$rc"
}
trap on_exit EXIT
trap 'exit 130' INT
trap 'exit 143' TERM

install -d -m 0700 "$DEST/volumes" "$DEST/config" "$DEST/metadata"
cp -a "$COMPOSE_FILE" "$OPENCTI_DIR/.env" "$OPENCTI_DIR/rabbitmq.conf" "$START_SCRIPT" "$DEST/config/"
for file in configure-trafficlens-opencti.sh sync_blockboard_opencti.py \
            ADMIN_CREDENTIALS.txt TRAFFICLENS_CREDENTIALS.txt SYNC_CREDENTIALS.txt \
            blockboard-sync-state.json; do
  [[ ! -f "$OPENCTI_DIR/$file" ]] || cp -a "$OPENCTI_DIR/$file" "$DEST/config/"
done
# PKI содержит private keys, а security/config — bcrypt-хэши. Они необходимы
# для восстановления защищённого стека и наследуют ограничение umask 077.
[[ ! -d "$OPENCTI_DIR/security" ]] || cp -a "$OPENCTI_DIR/security" "$DEST/config/security"
[[ ! -d "$OPENCTI_DIR/security-templates" ]] || \
  cp -a "$OPENCTI_DIR/security-templates" "$DEST/config/security-templates"
chmod 0600 "$DEST/config/.env"
find "$DEST/config" -maxdepth 1 -type f -name '*CREDENTIALS.txt' -exec chmod 0600 {} +

opensearch_curl() {
  podman exec opencti_opensearch_1 sh -c \
    'curl -fsS --cacert /usr/share/opensearch/config/security/root-ca.pem -u "admin:$OPENSEARCH_ADMIN_PASSWORD" "$@"' \
    sh "$@"
}

# Контрольные значения до остановки; секретов в ответах _count нет.
# top_queries-* не входит во вторую метрику: OpenSearch продолжает писать эту
# телеметрию даже в изолированной проверочной копии после восстановления.
opensearch_curl -m 30 https://localhost:9200/_count \
  > "$DEST/metadata/opensearch-count-before.json"
opensearch_curl -m 30 'https://localhost:9200/opencti_*/_count' \
  > "$DEST/metadata/opensearch-opencti-count-before.json"

RESTART_REQUIRED=1
podman stop --time 60 "${WRITERS[@]}"
# Writer'ы остановлены: завершаем отложенные операции до остановки хранилищ.
opensearch_curl -m 120 -X POST https://localhost:9200/_flush >/dev/null
podman exec opencti_redis_1 redis-cli SAVE >/dev/null
podman stop --time 60 "${DEPENDENCIES[@]}"

for name in "${VOLUMES[@]}"; do
  volume="opencti_${name}"
  archive="$DEST/volumes/$name.tar"
  podman volume export -o "$archive" "$volume" >/dev/null
  gzip -9 "$archive"
  gzip -t "$archive.gz"
  tar -tzf "$archive.gz" >/dev/null
  printf 'archived %s\n' "$volume"
done

python3 - "$DEST" <<'PY'
import datetime as dt
import hashlib
import json
from pathlib import Path
import subprocess
import sys

root = Path(sys.argv[1])
containers = {
    "opensearch": "opencti_opensearch_1",
    "minio": "opencti_minio_1",
    "redis": "opencti_redis_1",
    "rabbitmq": "opencti_rabbitmq_1",
    "opencti": "opencti_opencti_1",
    "worker": "opencti_worker_1",
}
images = {
    key: subprocess.check_output(
        ["podman", "inspect", name, "--format", "{{.Image}}"], text=True
    ).strip()
    for key, name in containers.items()
}
volumes = {}
for path in sorted((root / "volumes").glob("*.tar.gz")):
    volumes[path.name] = {
        "bytes": path.stat().st_size,
        "sha256": hashlib.sha256(path.read_bytes()).hexdigest(),
    }
count = json.loads((root / "metadata/opensearch-count-before.json").read_text())["count"]
opencti_count = json.loads(
    (root / "metadata/opensearch-opencti-count-before.json").read_text()
)["count"]
manifest = {
    "version": 1,
    "created_at": dt.datetime.now(dt.timezone.utc).isoformat(),
    "backup_type": "cold",
    "opensearch_documents_before": count,
    "opensearch_opencti_documents_before": opencti_count,
    "images": images,
    "volumes": volumes,
    "restore_verification": "deploy/verify-opencti-backup.sh",
}
(root / "manifest.json").write_text(
    json.dumps(manifest, ensure_ascii=False, indent=2) + "\n", encoding="utf-8"
)
PY
(
  cd "$DEST"
  find volumes config -type f -print0 | sort -z | xargs -0 sha256sum > SHA256SUMS
)

restart_stack
RESTART_REQUIRED=0
printf 'BACKUP_OK path=%s opensearch_documents=%s\n' "$DEST" \
  "$(python3 -c 'import json,sys; print(json.load(open(sys.argv[1]))["opensearch_documents_before"])' "$DEST/manifest.json")"
