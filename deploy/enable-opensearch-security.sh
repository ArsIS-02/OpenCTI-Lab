#!/usr/bin/env bash
set -euo pipefail
umask 077

OPENCTI_DIR="${OPENCTI_DIR:-/home/redos/opencti}"
NEXT_DIR="${NEXT_DIR:-$OPENCTI_DIR/security-next}"
BACKUP_DIR="${1:-}"
if [[ -z "$BACKUP_DIR" || "$BACKUP_DIR" == "--help" ]]; then
  echo "Usage: $0 /home/redos/opencti/backups/opencti-YYYYMMDD-HHMMSS"
  echo "Requires a verified cold backup. Data volumes are preserved."
  exit 0
fi
BACKUP_DIR="$(cd "$BACKUP_DIR" && pwd)"
[[ -f "$BACKUP_DIR/manifest.json" && -f "$BACKUP_DIR/SHA256SUMS" ]] || {
  echo "Not an OpenCTI backup: $BACKUP_DIR" >&2
  exit 1
}
(
  cd "$BACKUP_DIR"
  sha256sum -c SHA256SUMS >/dev/null
)
for file in docker-compose.yml start-opencti.sh backup-opencti.sh \
            generate-opensearch-security.sh; do
  [[ -f "$NEXT_DIR/$file" ]] || { echo "Missing staged file: $NEXT_DIR/$file" >&2; exit 1; }
done
[[ -d "$NEXT_DIR/security" ]] || { echo "Missing staged security templates" >&2; exit 1; }

cd "$OPENCTI_DIR"
STAMP="$(date +%Y%m%d-%H%M%S)"
ROLLBACK_DIR="$OPENCTI_DIR/backups/security-migration-$STAMP"
install -d -m 0700 "$ROLLBACK_DIR"
cp -a docker-compose.yml .env start-opencti.sh backup-opencti.sh "$ROLLBACK_DIR/"
RESTART_REQUIRED=0

rollback() {
  local rc=$?
  trap - EXIT
  if [[ "$rc" != 0 && "$RESTART_REQUIRED" == 1 ]]; then
    echo "Security migration failed; restoring the previous configuration" >&2
    cp -a "$ROLLBACK_DIR/docker-compose.yml" "$ROLLBACK_DIR/.env" \
      "$ROLLBACK_DIR/start-opencti.sh" "$ROLLBACK_DIR/backup-opencti.sh" "$OPENCTI_DIR/"
    podman stop --time 30 opencti_connector-opencti_1 opencti_connector-mitre_1 \
      opencti_worker_1 opencti_opencti_1 >/dev/null 2>&1 || true
    podman rm -f opencti_connector-opencti_1 opencti_connector-mitre_1 \
      opencti_worker_1 >/dev/null 2>&1 || true
    podman rm -f opencti_opencti_1 >/dev/null 2>&1 || true
    podman rm -f opencti_opensearch_1 >/dev/null 2>&1 || true
    if podman-compose up -d --no-deps opensearch && bash "$OPENCTI_DIR/start-opencti.sh"; then
      echo "SECURITY_ROLLBACK_OK" >&2
    else
      echo "SECURITY_ROLLBACK_FAILED; preserved configuration: $ROLLBACK_DIR" >&2
    fi
  elif [[ "$rc" != 0 ]]; then
    cp -a "$ROLLBACK_DIR/docker-compose.yml" "$ROLLBACK_DIR/.env" \
      "$ROLLBACK_DIR/start-opencti.sh" "$ROLLBACK_DIR/backup-opencti.sh" "$OPENCTI_DIR/"
  fi
  exit "$rc"
}
trap rollback EXIT
trap 'exit 130' INT
trap 'exit 143' TERM

cp -a .env .env.security-new
if ! grep -q '^OPENSEARCH_OPENCTI_PASSWORD=' .env.security-new; then
  printf '\nOPENSEARCH_OPENCTI_PASSWORD=%s\n' "$(openssl rand -base64 36)" >> .env.security-new
fi
chmod 0600 .env.security-new
mv .env.security-new .env
install -m 0700 "$NEXT_DIR/start-opencti.sh" "$OPENCTI_DIR/start-opencti.sh"
install -m 0700 "$NEXT_DIR/backup-opencti.sh" "$OPENCTI_DIR/backup-opencti.sh"
install -m 0700 "$NEXT_DIR/generate-opensearch-security.sh" \
  "$OPENCTI_DIR/generate-opensearch-security.sh"
rm -rf "$OPENCTI_DIR/security-templates"
cp -a "$NEXT_DIR/security" "$OPENCTI_DIR/security-templates"
OPENCTI_DIR="$OPENCTI_DIR" SECURITY_SOURCE="$OPENCTI_DIR/security-templates" \
  bash "$OPENCTI_DIR/generate-opensearch-security.sh"
install -m 0600 "$NEXT_DIR/docker-compose.yml" "$OPENCTI_DIR/docker-compose.yml"

RESTART_REQUIRED=1
podman stop --time 15 opencti_connector-opencti_1 opencti_connector-mitre_1 \
  opencti_worker_1 opencti_opencti_1
podman rm -f opencti_connector-opencti_1 opencti_connector-mitre_1 \
  opencti_worker_1
podman rm -f opencti_opencti_1
podman rm -f opencti_opensearch_1
podman-compose up -d --no-deps opensearch

ready=0
for i in $(seq 1 120); do
  if podman exec opencti_opensearch_1 sh -c \
      'curl -fsS -m 5 --cacert /usr/share/opensearch/config/security/root-ca.pem -u "admin:$OPENSEARCH_ADMIN_PASSWORD" https://localhost:9200/_cluster/health' \
      >/dev/null 2>&1; then
    ready=1
    break
  fi
  echo "secure opensearch wait $i"
  sleep 10
done
if [[ "$ready" != 1 ]]; then
  podman logs --tail 80 opencti_opensearch_1 >&2 || true
  echo "Secure OpenSearch did not become ready" >&2
  exit 1
fi

podman exec -w /usr/share/opensearch opencti_opensearch_1 \
  /usr/share/opensearch/plugins/opensearch-security/tools/securityadmin.sh \
  -cd config/opensearch-security -icl \
  -cacert config/security/root-ca.pem \
  -cert config/security/admin.pem -key config/security/admin-key.pem

unauth_code="$(podman exec opencti_opensearch_1 curl -sS -o /dev/null -w '%{http_code}' \
  --cacert /usr/share/opensearch/config/security/root-ca.pem https://localhost:9200/_count)"
opencti_code="$(podman exec opencti_opensearch_1 sh -c \
  'curl -sS -o /dev/null -w "%{http_code}" --cacert /usr/share/opensearch/config/security/root-ca.pem -u "opencti:$OPENSEARCH_OPENCTI_PASSWORD" https://localhost:9200/opencti_*/_count')"
forbidden_code="$(podman exec opencti_opensearch_1 sh -c \
  'curl -sS -o /dev/null -w "%{http_code}" --cacert /usr/share/opensearch/config/security/root-ca.pem -u "opencti:$OPENSEARCH_OPENCTI_PASSWORD" https://localhost:9200/_plugins/_security/api/internalusers')"
[[ "$unauth_code" == 401 && "$opencti_code" == 200 && "$forbidden_code" == 403 ]] || {
  echo "Unexpected security checks: unauth=$unauth_code opencti=$opencti_code forbidden=$forbidden_code" >&2
  exit 1
}
if [[ "${SECURITY_MIGRATION_OPENSEARCH_ONLY:-0}" == 1 ]]; then
  printf 'SECURITY_MIGRATION_OPENSEARCH_OK backup=%s rollback=%s\n' "$BACKUP_DIR" "$ROLLBACK_DIR"
  exit 0
fi

bash "$OPENCTI_DIR/start-opencti.sh"
ui_code="$(curl -sS -o /dev/null -w '%{http_code}' -m 20 https://opencti.apps.monitoring.test/login)"
[[ "$ui_code" == 200 ]] || { echo "OpenCTI HTTPS UI failed: $ui_code" >&2; exit 1; }
RESTART_REQUIRED=0
printf 'SECURITY_MIGRATION_OK backup=%s rollback=%s\n' "$BACKUP_DIR" "$ROLLBACK_DIR"
