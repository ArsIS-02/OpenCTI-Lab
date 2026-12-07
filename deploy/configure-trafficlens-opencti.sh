#!/usr/bin/env bash
set -euo pipefail

# Prefer the least-privilege service credential created on the OpenCTI host.
# An explicitly supplied TL_OPENCTI_TOKEN still takes precedence.
if [[ -z "${TL_OPENCTI_TOKEN:-}" && -f "$HOME/opencti/TRAFFICLENS_CREDENTIALS.txt" ]]; then
  set -a
  # shellcheck source=/dev/null
  . "$HOME/opencti/TRAFFICLENS_CREDENTIALS.txt"
  set +a
fi
: "${TL_OPENCTI_TOKEN:?set TL_OPENCTI_TOKEN or create ~/opencti/TRAFFICLENS_CREDENTIALS.txt}"

curl -fsS -m 10 http://127.0.0.1:8888/login >/dev/null

ENV_FILE="$HOME/.config/trafficlens.env"
cp -a "$ENV_FILE" "$ENV_FILE.bak.$(date +%Y%m%d%H%M%S)"
sed -i '/^TL_OPENCTI_URL=/d;/^TL_OPENCTI_TOKEN=/d' "$ENV_FILE"
printf 'TL_OPENCTI_URL=http://host.containers.internal:8888\nTL_OPENCTI_TOKEN=%s\n' "$TL_OPENCTI_TOKEN" >> "$ENV_FILE"
chmod 600 "$ENV_FILE"

systemctl --user restart trafficlens
for i in $(seq 1 30); do
  [ "$(systemctl --user is-active trafficlens 2>/dev/null || true)" = "active" ] && break
  sleep 2
done
[ "$(systemctl --user is-active trafficlens)" = "active" ]

podman exec trafficlens python3 -m trafficlens update-iocs --source opencti
podman exec trafficlens python3 -c "import sqlite3; con=sqlite3.connect('/data/trafficlens.db'); print(con.execute(\"select source,count(*) from iocs where source like '%opencti%' group by source\").fetchall())"
echo "TRAFFICLENS_OPENCTI_OK"
