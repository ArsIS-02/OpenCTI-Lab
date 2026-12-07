#!/usr/bin/env bash
# Read-only OpenSearch security and certificate health check.
set -euo pipefail
umask 077

OPENCTI_DIR="${OPENCTI_DIR:-/home/redos/opencti}"
WARN_DAYS="${SECURITY_CERT_WARN_DAYS:-30}"
[[ "$WARN_DAYS" =~ ^[0-9]+$ ]] || {
  echo "SECURITY_CERT_WARN_DAYS must be a non-negative integer" >&2
  exit 1
}

set -a
# shellcheck source=/dev/null
. "$OPENCTI_DIR/.env"
set +a
: "${OPENSEARCH_ADMIN_PASSWORD:?OPENSEARCH_ADMIN_PASSWORD is required}"
: "${OPENSEARCH_OPENCTI_PASSWORD:?OPENSEARCH_OPENCTI_PASSWORD is required}"
PROJECT_NAME="${COMPOSE_PROJECT_NAME:-opencti}"
OS_CONTAINER="${PROJECT_NAME}_opensearch_1"
OPENCTI_CONTAINER="${PROJECT_NAME}_opencti_1"
SECURITY_DIR="$OPENCTI_DIR/security"
PKI_DIR="$SECURITY_DIR/pki"
UI_URL="${SECURITY_CHECK_UI_URL:-${OPENCTI_BASE_URL%/}/login}"

for command in curl openssl podman python3; do
  command -v "$command" >/dev/null || {
    echo "Required command not found: $command" >&2
    exit 1
  }
done

fail() {
  printf 'SECURITY_CHECK_FAILED %s\n' "$*" >&2
  exit 1
}

[[ "$(podman inspect "$OS_CONTAINER" --format '{{.State.Status}}')" == running ]] || \
  fail "OpenSearch container is not running"
[[ "$(podman inspect "$OS_CONTAINER" --format '{{.State.Health.Status}}')" == healthy ]] || \
  fail "OpenSearch container is not healthy"

grep -q '^plugins.security.disabled: false$' "$SECURITY_DIR/opensearch.yml" || \
  fail "Security plugin is not enabled"
grep -q '^plugins.security.ssl.http.enabled: true$' "$SECURITY_DIR/opensearch.yml" || \
  fail "REST TLS is not enabled"
grep -q '^plugins.security.ssl.transport.pemcert_filepath: security/node.pem$' \
  "$SECURITY_DIR/opensearch.yml" || fail "Transport TLS certificate is not configured"

openssl verify -CAfile "$PKI_DIR/root-ca.pem" \
  "$PKI_DIR/node.pem" "$PKI_DIR/admin.pem" >/dev/null || \
  fail "Certificate chain verification failed"

warning=0
check_certificate() {
  local name="$1"
  local file="$2"
  local expiry
  expiry="$(openssl x509 -in "$file" -noout -enddate | cut -d= -f2-)"
  openssl x509 -in "$file" -noout -checkend 0 >/dev/null || \
    fail "$name certificate expired: $expiry"
  if ! openssl x509 -in "$file" -noout -checkend "$((WARN_DAYS * 86400))" >/dev/null; then
    printf 'SECURITY_CERT_WARNING name=%s expires=%s\n' "$name" "$expiry"
    warning=1
  else
    printf 'SECURITY_CERT_OK name=%s expires=%s\n' "$name" "$expiry"
  fi
}
check_certificate root-ca "$PKI_DIR/root-ca.pem"
check_certificate node "$PKI_DIR/node.pem"
check_certificate admin "$PKI_DIR/admin.pem"

request_code() {
  local user="$1"
  local url="$2"
  case "$user" in
    none)
      podman exec "$OS_CONTAINER" curl -sS -o /dev/null -w '%{http_code}' \
        --cacert /usr/share/opensearch/config/security/root-ca.pem "$url"
      ;;
    admin)
      podman exec "$OS_CONTAINER" sh -c \
        'curl -sS -o /dev/null -w "%{http_code}" --cacert /usr/share/opensearch/config/security/root-ca.pem -u "admin:$OPENSEARCH_ADMIN_PASSWORD" "$0"' "$url"
      ;;
    opencti)
      podman exec "$OS_CONTAINER" sh -c \
        'curl -sS -o /dev/null -w "%{http_code}" --cacert /usr/share/opensearch/config/security/root-ca.pem -u "opencti:$OPENSEARCH_OPENCTI_PASSWORD" "$0"' "$url"
      ;;
    wrong)
      podman exec "$OS_CONTAINER" curl -sS -o /dev/null -w '%{http_code}' \
        --cacert /usr/share/opensearch/config/security/root-ca.pem \
        -u 'opencti:definitely-wrong-password' "$url"
      ;;
    *) fail "Unknown test identity: $user" ;;
  esac
}

unauth="$(request_code none https://localhost:9200/_count)"
wrong="$(request_code wrong https://localhost:9200/_count)"
admin="$(request_code admin https://localhost:9200/_cluster/health)"
opencti="$(request_code opencti 'https://localhost:9200/opencti_*/_count')"
forbidden="$(request_code opencti https://localhost:9200/_plugins/_security/api/internalusers)"
[[ "$unauth" == 401 && "$wrong" == 401 && "$admin" == 200 && \
   "$opencti" == 200 && "$forbidden" == 403 ]] || \
  fail "Unexpected HTTP codes: unauth=$unauth wrong=$wrong admin=$admin opencti=$opencti forbidden=$forbidden"
printf 'SECURITY_HTTP_OK unauth=%s wrong=%s admin=%s opencti=%s forbidden=%s\n' \
  "$unauth" "$wrong" "$admin" "$opencti" "$forbidden"

podman exec "$OS_CONTAINER" sh -c \
  'curl -fsS --cacert /usr/share/opensearch/config/security/root-ca.pem -u "admin:$OPENSEARCH_ADMIN_PASSWORD" https://localhost:9200/_plugins/_security/api/roles/opencti_platform' | \
python3 -c '
import json
import sys
payload = json.load(sys.stdin)
role = payload["opencti_platform"]
required = {
    "cluster_composite_ops",
    "cluster_manage_index_templates",
    "cluster_manage_pipelines",
    "cluster_monitor",
}
actual = set(role.get("cluster_permissions", []))
missing = sorted(required - actual)
assert not missing, f"Missing cluster permissions: {missing}"
assert any(
    "opencti*" in permission.get("index_patterns", [])
    and "indices_all" in permission.get("allowed_actions", [])
    for permission in role.get("index_permissions", [])
), "opencti* indices_all permission is missing"
print("SECURITY_ROLE_OK role=opencti_platform")
' || fail "OpenCTI role validation failed"

podman exec "$OPENCTI_CONTAINER" sh -c '
  [[ "$ELASTICSEARCH__URL" == "https://opensearch:9200" ]] &&
  [[ "$ELASTICSEARCH__USERNAME" == "opencti" ]] &&
  [[ "$ELASTICSEARCH__SSL__REJECT_UNAUTHORIZED" == "true" ]] &&
  [[ -n "$ELASTICSEARCH__SSL__CA" ]] &&
  [[ -r "$ELASTICSEARCH__SSL__CA" ]]
' || fail "OpenCTI TLS/CA configuration is invalid"
printf 'SECURITY_OPENCTI_TLS_OK\n'

ui="$(curl -sS -o /dev/null -w '%{http_code}' -m 20 "$UI_URL")"
[[ "$ui" == 200 ]] || fail "OpenCTI UI returned $ui"
printf 'SECURITY_UI_OK code=%s\n' "$ui"

if [[ "$warning" == 1 ]]; then
  printf 'SECURITY_CHECK_WARNING certificates expire within %s days\n' "$WARN_DAYS"
  exit 2
fi
printf 'SECURITY_CHECK_OK\n'
