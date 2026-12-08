#!/usr/bin/env python3
"""Sync TrafficLens sightings into OpenCTI as STIX sighting relationships.

Reads the TrafficLens SQLite database read-only (via a temporary snapshot),
aggregates observations per indicator value (jobs count, first/last seen),
matches values to OpenCTI indicators by exact STIX pattern value, and creates
sightings where_sighted at the "trafficlens.monitoring.test" System identity.

Default mode is dry-run. --apply creates the identity (if missing) and
sightings. Indicators are never created or modified here: unmatched values
are reported and skipped. Nothing in TrafficLens, BlockBoard or Keenetic is
changed.
"""
import argparse
import datetime as dt
import json
import os
from pathlib import Path
import re
import shutil
import sqlite3
import tempfile
import urllib.request

TL_DB = Path("/home/redos/trafficlens/data/trafficlens.db")
SYSTEM_NAME = "trafficlens.monitoring.test"
URL = os.environ.get("OPENCTI_URL", "http://127.0.0.1:8888") + "/graphql"

PATTERN_VALUE_RE = re.compile(r"\[([a-z0-9-]+):([a-z_.'A-Z0-9-]+)\s*=\s*'((?:[^'\\]|\\.)+)'\]")

TYPE_TO_STIX = {
    "domain": "domain-name:value",
    "ip": "ipv4-addr:value",
    "url": "url:value",
    "sha256": "file:hashes.'SHA-256'",
}


def load_token():
    for name in ("OPENCTI_ADMIN_TOKEN", "OPENCTI_TOKEN"):
        if os.environ.get(name):
            return os.environ[name]
    creds_file = Path.home() / "opencti" / "SYNC_CREDENTIALS.txt"
    if creds_file.exists():
        for raw in creds_file.read_text().splitlines():
            line = raw.strip()
            if not line or line.startswith("#") or "=" not in line:
                continue
            key, value = line.removeprefix("export ").split("=", 1)
            if key.strip() in ("OPENCTI_TOKEN", "OPENCTI_ADMIN_TOKEN"):
                return value.strip().strip("\"'")
    raise SystemExit("No OpenCTI token in env or ~/opencti/SYNC_CREDENTIALS.txt")


TOKEN = load_token()


def gql(query, variables=None):
    req = urllib.request.Request(
        URL,
        data=json.dumps({"query": query, "variables": variables or {}}).encode(),
        headers={"Content-Type": "application/json",
                 "Authorization": "Bearer " + TOKEN})
    with urllib.request.urlopen(req, timeout=120) as r:
        payload = json.load(r)
    if payload.get("errors"):
        raise RuntimeError(json.dumps(payload["errors"], ensure_ascii=False)[:600])
    return payload["data"]


def read_trafficlens_sightings():
    """Aggregate TrafficLens sightings per (type, value) from a snapshot."""
    tmp = Path(tempfile.mkstemp(prefix="tl-sightings-", suffix=".db")[1])
    try:
        shutil.copyfile(TL_DB, tmp)
        db = sqlite3.connect(f"file:{tmp}?mode=ro", uri=True)
        db.row_factory = sqlite3.Row
        rows = db.execute(
            "SELECT type, value, job_id, ts FROM sightings"
        ).fetchall()
        db.close()
    finally:
        tmp.unlink(missing_ok=True)
    agg = {}
    for r in rows:
        key = (r["type"], r["value"])
        entry = agg.setdefault(key, {"jobs": set(), "first": r["ts"], "last": r["ts"]})
        entry["jobs"].add(r["job_id"])
        entry["first"] = min(entry["first"], r["ts"])
        entry["last"] = max(entry["last"], r["ts"])
    return agg


def fetch_indicators():
    """All indicators, indexed by exact STIX pattern value."""
    out = {}
    after = None
    while True:
        data = gql("""
query($after: ID) {
  indicators(first: 500, after: $after) {
    edges { node { id name pattern revoked x_opencti_score } }
    pageInfo { hasNextPage endCursor }
  }
}""", {"after": after})
        for edge in data["indicators"]["edges"]:
            node = edge["node"]
            m = PATTERN_VALUE_RE.search(node["pattern"] or "")
            if m:
                out.setdefault(m.group(3), []).append(node)
        if not data["indicators"]["pageInfo"]["hasNextPage"]:
            break
        after = data["indicators"]["pageInfo"]["endCursor"]
    return out


def ensure_system():
    data = gql("""
query { identities(first: 50, types: ["System"]) { edges { node { id name } } } }""")
    for edge in data["identities"]["edges"]:
        if edge["node"]["name"] == SYSTEM_NAME:
            return edge["node"]["id"], False
    return None, True


def existing_sightings(from_id, to_id):
    data = gql("""
query($fromId: StixRef, $toId: StixRef) {
  stixSightingRelationships(first: 100, fromId: $fromId, toId: $toId) {
    edges { node { id first_seen last_seen attribute_count } }
  }
}""", {"fromId": from_id, "toId": to_id})
    return [e["node"] for e in data["stixSightingRelationships"]["edges"]]


def iso(ts):
    return dt.datetime.fromtimestamp(ts, tz=dt.timezone.utc).strftime("%Y-%m-%dT%H:%M:%S.000Z")


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--apply", action="store_true", help="create sightings (default: dry-run)")
    parser.add_argument("--report", help="write JSON report")
    args = parser.parse_args()

    agg = read_trafficlens_sightings()
    indicators = fetch_indicators()
    system_id, system_missing = ensure_system()

    report = {"mode": "apply" if args.apply else "dry-run",
              "trafficlens_values": len(agg), "system": SYSTEM_NAME,
              "system_missing": system_missing,
              "matched": [], "unmatched": [], "skipped_existing": [],
              "created": [], "errors": []}

    if args.apply and system_missing:
        created = gql("""
mutation($input: IdentityAddInput!) {
  identityAdd(input: $input) { id name }
}""", {"input": {"type": "System", "name": SYSTEM_NAME,
                 "description": "Сенсор TrafficLens: наблюдения IOC в задачах анализа pcap"}})
        system_id = created["identityAdd"]["id"]
        report["system_created"] = system_id

    for (stype, value), entry in sorted(agg.items()):
        nodes = indicators.get(value)
        if not nodes:
            report["unmatched"].append({"type": stype, "value": value,
                                        "jobs": len(entry["jobs"]),
                                        "reason": "no indicator with this exact value"})
            continue
        node = nodes[0]
        if len(nodes) > 1:
            report["errors"].append({"value": value, "reason": "duplicate indicators"})
            continue
        existing = existing_sightings(node["id"], system_id) if system_id else []
        last_iso = iso(entry["last"])
        if existing and any(s["last_seen"] >= last_iso for s in existing):
            report["skipped_existing"].append({"value": value, "indicator": node["name"]})
            continue
        item = {"value": value, "type": stype, "indicator": node["name"],
                "jobs": len(entry["jobs"]),
                "first_seen": iso(entry["first"]), "last_seen": last_iso}
        if args.apply:
            data = gql("""
mutation($input: StixSightingRelationshipAddInput!) {
  stixSightingRelationshipAdd(input: $input) { id first_seen last_seen attribute_count }
}""", {"input": {
                "fromId": node["id"],
                "toId": system_id,
                "attribute_count": len(entry["jobs"]),
                "first_seen": iso(entry["first"]),
                "last_seen": last_iso,
                "description": f"TrafficLens: значение встречено в {len(entry['jobs'])} задачах анализа pcap",
                "x_opencti_negative": False,
                "confidence": 60,
            }})
            item["sighting"] = data["stixSightingRelationshipAdd"]
            report["created"].append(item)
        else:
            report["matched"].append(item)

    print(json.dumps(report, ensure_ascii=False, indent=2, default=str))
    if args.report:
        Path(args.report).write_text(
            json.dumps(report, ensure_ascii=False, indent=2, default=str) + "\n",
            encoding="utf-8")


if __name__ == "__main__":
    main()
