#!/usr/bin/env bash
set -euo pipefail
umask 077

BACKUP_DIR="${1:-}"
LEGACY_OPENCTI_COUNT="${2:-}"
if [[ -z "$BACKUP_DIR" || "$BACKUP_DIR" == "--help" ]]; then
  echo "Usage: $0 /home/redos/opencti/backups/opencti-YYYYMMDD-HHMMSS [legacy_opencti_count]"
  echo "Restores archives into temporary volumes; production is not changed."
  echo "The optional count is only for backups without opensearch_opencti_documents_before."
  exit 0
fi
if [[ -n "$LEGACY_OPENCTI_COUNT" && ! "$LEGACY_OPENCTI_COUNT" =~ ^[0-9]+$ ]]; then
  echo "legacy_opencti_count must be a non-negative integer" >&2
  exit 1
fi
BACKUP_DIR="$(cd "$BACKUP_DIR" && pwd)"
[[ -f "$BACKUP_DIR/manifest.json" && -f "$BACKUP_DIR/SHA256SUMS" ]] || {
  echo "Not an OpenCTI backup directory: $BACKUP_DIR" >&2
  exit 1
}
VOLUMES=(esdata s3data redisdata amqpdata)
PREFIX="opencti-restore-check-$(date +%s)-$$"
CHECK_CONTAINER="$PREFIX-opensearch"
TEMP_VOLUMES=()

cleanup() {
  podman rm -f "$CHECK_CONTAINER" >/dev/null 2>&1 || true
  if ((${#TEMP_VOLUMES[@]})); then
    podman volume rm -f "${TEMP_VOLUMES[@]}" >/dev/null 2>&1 || true
  fi
}
trap cleanup EXIT INT TERM

(
  cd "$BACKUP_DIR"
  sha256sum -c SHA256SUMS
)

for name in "${VOLUMES[@]}"; do
  archive="$BACKUP_DIR/volumes/$name.tar.gz"
  [[ -f "$archive" ]] || { echo "Missing archive: $archive" >&2; exit 1; }
  gzip -t "$archive"
  volume="$PREFIX-$name"
  podman volume create "$volume" >/dev/null
  TEMP_VOLUMES+=("$volume")
  podman volume import "$volume" "$archive" >/dev/null
  mount="$(podman volume inspect "$volume" --format '{{.Mountpoint}}')"
  case "$name" in
    esdata) [[ -d "$mount/nodes" ]] ;;
    s3data) [[ -d "$mount/opencti-bucket" ]] ;;
    redisdata) [[ -s "$mount/dump.rdb" ]] ;;
    amqpdata) [[ -d "$mount/mnesia" ]] ;;
  esac
  printf 'restored %s\n' "$volume"
done

image_for() {
  python3 -c 'import json,sys; print(json.load(open(sys.argv[1]))["images"][sys.argv[2]])' \
    "$BACKUP_DIR/manifest.json" "$1"
}

# Проверяем Redis штатным читателем RDB, не запуская второй сервер.
podman run --rm --entrypoint redis-check-rdb \
  -v "$PREFIX-redisdata:/data:ro" "$(image_for redis)" /data/dump.rdb

# Запускаем изолированную копию OpenSearch без опубликованных портов.
podman run -d --name "$CHECK_CONTAINER" \
  --ulimit memlock=-1:-1 --ulimit nofile=65536:65536 \
  -e discovery.type=single-node \
  -e cluster.name="$PREFIX" \
  -e DISABLE_SECURITY_PLUGIN=true \
  -e OPENSEARCH_JAVA_OPTS=-Xms1g\ -Xmx1g \
  -v "$PREFIX-esdata:/usr/share/opensearch/data" \
  "$(image_for opensearch)" >/dev/null

health_file=/tmp/"$CHECK_CONTAINER"-health.json
count_file=/tmp/"$CHECK_CONTAINER"-count.json
opencti_count_file=/tmp/"$CHECK_CONTAINER"-opencti-count.json
ready=0
# HTTP может ответить до восстановления всех primary shards. Ждём yellow:
# для single-node это означает, что все primary shards активны; replica могут
# оставаться unassigned, как и в исходном одноузловом production.
for _ in $(seq 1 90); do
  if podman exec "$CHECK_CONTAINER" curl -fsS -m 20 \
      'http://localhost:9200/_cluster/health?wait_for_status=yellow&timeout=10s' \
      > "$health_file" 2>/dev/null && \
      python3 - "$health_file" <<'PY'
import json
import sys
health = json.load(open(sys.argv[1]))
if health.get("timed_out", True) or health.get("status") not in {"yellow", "green"}:
    raise SystemExit(1)
if health.get("initializing_shards") != 0:
    raise SystemExit(1)
PY
  then
    ready=1
    break
  fi
  sleep 5
done
if [[ "$ready" != 1 ]]; then
  podman logs --tail 80 "$CHECK_CONTAINER" >&2 || true
  [[ ! -f "$health_file" ]] || cat "$health_file" >&2
  rm -f "$health_file" "$count_file" "$opencti_count_file"
  echo "Restored OpenSearch did not recover all primary shards" >&2
  exit 1
fi
podman exec "$CHECK_CONTAINER" curl -fsS -m 30 http://localhost:9200/_count > "$count_file"
podman exec "$CHECK_CONTAINER" curl -fsS -m 30 'http://localhost:9200/opencti_*/_count' \
  > "$opencti_count_file"
if ! python3 - "$BACKUP_DIR/manifest.json" "$count_file" "$opencti_count_file" \
    "$health_file" "$LEGACY_OPENCTI_COUNT" <<'PY'
import json
import sys
manifest = json.load(open(sys.argv[1]))
expected_total = manifest["opensearch_documents_before"]
actual_total = json.load(open(sys.argv[2]))["count"]
actual_opencti = json.load(open(sys.argv[3]))["count"]
health = json.load(open(sys.argv[4]))
legacy_opencti = sys.argv[5]
expected_opencti = manifest.get("opensearch_opencti_documents_before")
source = "manifest"
if expected_opencti is None and legacy_opencti:
    expected_opencti = int(legacy_opencti)
    source = "explicit_legacy_count"
print(
    "opensearch_health "
    f"status={health['status']} active_primary_shards={health['active_primary_shards']} "
    f"initializing_shards={health['initializing_shards']} "
    f"unassigned_shards={health['unassigned_shards']}"
)
print(f"opensearch_documents expected={expected_total} restored={actual_total}")
if expected_opencti is None:
    if actual_total != expected_total:
        raise SystemExit("Restored OpenSearch document count differs")
else:
    print(
        "opensearch_opencti_documents "
        f"expected={expected_opencti} restored={actual_opencti} source={source}"
    )
    if actual_opencti != expected_opencti:
        raise SystemExit("Restored OpenCTI document count differs")
PY
then
  # При расхождении сохраняем в журнал root-count каждого индекса: _cat/indices
  # учитывает nested-документы и для этой сверки не подходит.
  for index in $(podman exec "$CHECK_CONTAINER" curl -fsS -m 30 \
      'http://localhost:9200/_cat/indices?h=index'); do
    printf 'restored_index=%s ' "$index"
    podman exec "$CHECK_CONTAINER" curl -fsS -m 30 \
      "http://localhost:9200/$index/_count" || true
    printf '\n'
  done
  rm -f "$health_file" "$count_file" "$opencti_count_file"
  exit 1
fi
rm -f "$health_file" "$count_file" "$opencti_count_file"
printf 'RESTORE_VERIFY_OK backup=%s\n' "$BACKUP_DIR"
