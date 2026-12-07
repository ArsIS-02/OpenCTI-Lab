#!/usr/bin/env bash
set -euo pipefail
umask 077

OPENCTI_DIR="${OPENCTI_DIR:-/home/redos/opencti}"
SECURITY_SOURCE="${SECURITY_SOURCE:-$OPENCTI_DIR/security-templates}"
SECURITY_DIR="$OPENCTI_DIR/security"
PKI_DIR="$SECURITY_DIR/pki"
CONFIG_DIR="$SECURITY_DIR/config"
OS_IMAGE="${OPENSEARCH_IMAGE:-docker.io/opensearchproject/opensearch:3.8.0}"

set -a
# shellcheck source=/dev/null
. "$OPENCTI_DIR/.env"
set +a
: "${OPENSEARCH_ADMIN_PASSWORD:?OPENSEARCH_ADMIN_PASSWORD is required}"
: "${OPENSEARCH_OPENCTI_PASSWORD:?OPENSEARCH_OPENCTI_PASSWORD is required}"
for command in openssl podman python3; do
  command -v "$command" >/dev/null || { echo "Required command not found: $command" >&2; exit 1; }
done
[[ -f "$SECURITY_SOURCE/opensearch.yml" && \
   -f "$SECURITY_SOURCE/config/internal_users.yml.template" ]] || {
  echo "Security templates not found: $SECURITY_SOURCE" >&2
  exit 1
}

install -d -m 0700 "$SECURITY_DIR" "$PKI_DIR" "$CONFIG_DIR"
pki_files=(root-ca.pem root-ca-key.pem node.pem node-key.pem admin.pem admin-key.pem)
pki_complete=1
for file in "${pki_files[@]}"; do
  [[ -s "$PKI_DIR/$file" ]] || pki_complete=0
done
if [[ "$pki_complete" == 0 ]]; then
  for file in "${pki_files[@]}"; do
    [[ ! -e "$PKI_DIR/$file" ]] || {
      echo "Partial PKI is not overwritten: $PKI_DIR/$file" >&2
      exit 1
    }
  done

  openssl req -x509 -newkey rsa:3072 -nodes -sha256 -days 3650 \
    -subj '/CN=OpenCTI OpenSearch Root CA' \
    -keyout "$PKI_DIR/root-ca-key.pem" -out "$PKI_DIR/root-ca.pem" >/dev/null 2>&1

  cat > "$PKI_DIR/node-ext.cnf" <<'EOF'
basicConstraints=critical,CA:false
keyUsage=digitalSignature,keyEncipherment
extendedKeyUsage=serverAuth,clientAuth
subjectAltName=DNS:opensearch,DNS:localhost,IP:127.0.0.1
EOF
  openssl req -newkey rsa:3072 -nodes -sha256 \
    -subj '/CN=opensearch/OU=OpenCTI/O=Monitoring' \
    -keyout "$PKI_DIR/node-key.pem" -out "$PKI_DIR/node.csr" >/dev/null 2>&1
  openssl x509 -req -sha256 -days 825 -in "$PKI_DIR/node.csr" \
    -CA "$PKI_DIR/root-ca.pem" -CAkey "$PKI_DIR/root-ca-key.pem" -CAcreateserial \
    -extfile "$PKI_DIR/node-ext.cnf" -out "$PKI_DIR/node.pem" >/dev/null 2>&1

  cat > "$PKI_DIR/admin-ext.cnf" <<'EOF'
basicConstraints=critical,CA:false
keyUsage=digitalSignature,keyEncipherment
extendedKeyUsage=clientAuth
EOF
  openssl req -newkey rsa:3072 -nodes -sha256 \
    -subj '/CN=opencti-security-admin/OU=OpenCTI/O=Monitoring' \
    -keyout "$PKI_DIR/admin-key.pem" -out "$PKI_DIR/admin.csr" >/dev/null 2>&1
  openssl x509 -req -sha256 -days 825 -in "$PKI_DIR/admin.csr" \
    -CA "$PKI_DIR/root-ca.pem" -CAkey "$PKI_DIR/root-ca-key.pem" -CAcreateserial \
    -extfile "$PKI_DIR/admin-ext.cnf" -out "$PKI_DIR/admin.pem" >/dev/null 2>&1
  rm -f "$PKI_DIR/node.csr" "$PKI_DIR/admin.csr"
fi

admin_hash="$(podman run --rm \
  --entrypoint /usr/share/opensearch/plugins/opensearch-security/tools/hash.sh \
  "$OS_IMAGE" -p "$OPENSEARCH_ADMIN_PASSWORD")"
opencti_hash="$(podman run --rm \
  --entrypoint /usr/share/opensearch/plugins/opensearch-security/tools/hash.sh \
  "$OS_IMAGE" -p "$OPENSEARCH_OPENCTI_PASSWORD")"
[[ "$admin_hash" == \$2* && "$opencti_hash" == \$2* ]] || {
  echo "OpenSearch bcrypt generation failed" >&2
  exit 1
}

cp "$SECURITY_SOURCE/opensearch.yml" "$SECURITY_DIR/opensearch.yml"
cp "$SECURITY_SOURCE/config/"*.yml "$CONFIG_DIR/"
ADMIN_BCRYPT="$admin_hash" OPENCTI_BCRYPT="$opencti_hash" python3 - \
  "$SECURITY_SOURCE/config/internal_users.yml.template" "$CONFIG_DIR/internal_users.yml" <<'PY'
import os
from pathlib import Path
import sys
body = Path(sys.argv[1]).read_text(encoding="utf-8")
body = body.replace("__ADMIN_BCRYPT__", os.environ["ADMIN_BCRYPT"])
body = body.replace("__OPENCTI_BCRYPT__", os.environ["OPENCTI_BCRYPT"])
Path(sys.argv[2]).write_text(body, encoding="utf-8")
PY

# В rootless Podman UID/GID 1000 контейнера отображаются в subuid/subgid.
# Оставляем владельцем redos (UID 0 в user namespace), а процессу OpenSearch
# даём только групповое чтение. Для backup redos сохраняет доступ владельца.
find "$SECURITY_DIR" -type d -exec chmod 0750 {} +
find "$SECURITY_DIR" -type f -exec chmod 0640 {} +
chmod 0644 "$PKI_DIR/root-ca.pem" "$PKI_DIR/node.pem" "$PKI_DIR/admin.pem"
podman unshare chown -R 0:1000 "$SECURITY_DIR"
openssl verify -CAfile "$PKI_DIR/root-ca.pem" \
  "$PKI_DIR/node.pem" "$PKI_DIR/admin.pem" >/dev/null
printf 'SECURITY_CONFIG_OK path=%s\n' "$SECURITY_DIR"
