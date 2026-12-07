#!/usr/bin/env bash
set -euo pipefail

# HTTPS через Caddy для rootless TrafficLens на том же хосте, что и OpenCTI.
OPENCTI_HOST="${OPENCTI_HOST:-opencti.apps.monitoring.test}"
OPENCTI_URL="${OPENCTI_URL:-https://${OPENCTI_HOST}}"
CA_SOURCE="${OPENCTI_CA_SOURCE:-$HOME/n8n-docker-caddy/caddy_data/caddy/pki/authorities/local/root.crt}"
ENV_FILE="$HOME/.config/trafficlens.env"
UNIT_FILE="$HOME/.config/containers/systemd/trafficlens.container"
DATA_DIR="${TRAFFICLENS_DATA_DIR:-$HOME/trafficlens/data}"
CONFIG_FILE="$DATA_DIR/config/trafficlens.yaml"
CA_FILE="$DATA_DIR/config/opencti-ca.pem"
CA_CONTAINER_FILE="/data/config/opencti-ca.pem"

# Prefer the least-privilege service credential created on the OpenCTI host.
# An explicitly supplied TL_OPENCTI_TOKEN still takes precedence.
if [[ -z "${TL_OPENCTI_TOKEN:-}" && -f "$HOME/opencti/TRAFFICLENS_CREDENTIALS.txt" ]]; then
  set -a
  # shellcheck source=/dev/null
  . "$HOME/opencti/TRAFFICLENS_CREDENTIALS.txt"
  set +a
fi
: "${TL_OPENCTI_TOKEN:?set TL_OPENCTI_TOKEN or create ~/opencti/TRAFFICLENS_CREDENTIALS.txt}"

for file in "$CA_SOURCE" "$ENV_FILE" "$UNIT_FILE" "$CONFIG_FILE"; do
  [[ -f "$file" ]] || { echo "Required file not found: $file" >&2; exit 1; }
done
curl -fsS -m 15 --cacert "$CA_SOURCE" "$OPENCTI_URL/login" >/dev/null

# В rootless Podman адрес хоста отличается от адреса на самом хосте.
CONTAINER_GATEWAY="${CONTAINER_GATEWAY:-$(podman exec trafficlens python3 -c \
  'import socket; print(socket.gethostbyname("host.containers.internal"))')}"
BACKUP_DIR="$HOME/opencti/backups/trafficlens-https-$(date +%Y%m%d-%H%M%S)"
install -d -m 0700 "$BACKUP_DIR"
cp -a "$ENV_FILE" "$UNIT_FILE" "$CONFIG_FILE" "$BACKUP_DIR"/
[[ ! -f "$CA_FILE" ]] || cp -a "$CA_FILE" "$BACKUP_DIR"/
printf 'Backup: %s\n' "$BACKUP_DIR"

install -m 0644 "$CA_SOURCE" "$CA_FILE"
sed -i "\|^AddHost=${OPENCTI_HOST}:|d" "$UNIT_FILE"
sed -i "\|^Volume=%h/trafficlens/data:/data:z\$|a AddHost=${OPENCTI_HOST}:${CONTAINER_GATEWAY}" "$UNIT_FILE"
grep -qF "AddHost=${OPENCTI_HOST}:${CONTAINER_GATEWAY}" "$UNIT_FILE"

# Изменяем только iocs.opencti.verify_tls, сохраняя остальной YAML и комментарии.
python3 - "$CONFIG_FILE" "$CA_CONTAINER_FILE" <<'PY'
from pathlib import Path
import sys

path = Path(sys.argv[1])
ca_file = sys.argv[2]
lines = path.read_text(encoding="utf-8").splitlines()


def section(key, start=0, end=None, indent=0):
    end = len(lines) if end is None else end
    prefix = " " * indent + key + ":"
    for index in range(start, end):
        if not lines[index].startswith(prefix):
            continue
        following = index + 1
        while following < end:
            line = lines[following]
            if line.strip() and not line.lstrip().startswith("#"):
                current_indent = len(line) - len(line.lstrip())
                if current_indent <= indent:
                    break
            following += 1
        return index, following
    return None


iocs = section("iocs")
if iocs is None:
    lines.extend(["iocs:", "  opencti:", f"    verify_tls: {ca_file}"])
else:
    opencti = section("opencti", iocs[0] + 1, iocs[1], 2)
    if opencti is None:
        lines[iocs[0] + 1:iocs[0] + 1] = ["  opencti:", f"    verify_tls: {ca_file}"]
    else:
        verify = section("verify_tls", opencti[0] + 1, opencti[1], 4)
        if verify is None:
            lines.insert(opencti[0] + 1, f"    verify_tls: {ca_file}")
        else:
            lines[verify[0]] = f"    verify_tls: {ca_file}"

temporary = path.with_suffix(path.suffix + ".tmp")
temporary.write_text("\n".join(lines) + "\n", encoding="utf-8")
temporary.replace(path)
PY
python3 - "$CONFIG_FILE" "$CA_CONTAINER_FILE" <<'PY'
import sys
import yaml
with open(sys.argv[1], encoding="utf-8") as stream:
    config = yaml.safe_load(stream) or {}
actual = config["iocs"]["opencti"]["verify_tls"]
assert actual == sys.argv[2], (actual, sys.argv[2])
PY

if command -v getenforce >/dev/null && [[ "$(getenforce)" != "Disabled" ]]; then
  chcon --reference="$DATA_DIR" "$CA_FILE" "$CONFIG_FILE"
fi
sed -i '/^TL_OPENCTI_URL=/d;/^TL_OPENCTI_TOKEN=/d' "$ENV_FILE"
printf 'TL_OPENCTI_URL=%s\nTL_OPENCTI_TOKEN=%s\n' "$OPENCTI_URL" "$TL_OPENCTI_TOKEN" >> "$ENV_FILE"
chmod 600 "$ENV_FILE"

systemctl --user daemon-reload
systemctl --user restart trafficlens
state=unknown
health=unknown
for _ in $(seq 1 45); do
  state="$(systemctl --user is-active trafficlens 2>/dev/null || true)"
  health="$(podman inspect trafficlens --format '{{if .State.Health}}{{.State.Health.Status}}{{else}}{{.State.Status}}{{end}}' 2>/dev/null || true)"
  [[ "$state" == active && "$health" == healthy ]] && break
  sleep 2
done
printf 'TrafficLens: service=%s health=%s\n' "$state" "$health"
[[ "$state" == active && "$health" == healthy ]]

SYNC_OUTPUT="$(podman exec trafficlens python3 -m trafficlens update-iocs --source opencti 2>&1)"
printf '%s\n' "$SYNC_OUTPUT"
grep -q '"k": "feed_ok"' <<<"$SYNC_OUTPUT"
grep -q '"errs": 0' <<<"$SYNC_OUTPUT"
podman exec trafficlens python3 -c "import sqlite3; con=sqlite3.connect('/data/trafficlens.db'); print(con.execute(\"select source,count(*) from iocs where source like '%opencti%' group by source\").fetchall())"
echo "TRAFFICLENS_OPENCTI_HTTPS_OK"
