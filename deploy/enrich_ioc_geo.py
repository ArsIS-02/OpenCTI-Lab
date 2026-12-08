#!/usr/bin/env python3
"""Geo-enrich OpenCTI IP indicators using the TrafficLens ASN table.

For every OpenCTI indicator with an [ipv4-addr:value = 'X'] pattern:
  1. resolve the country code from ~/trafficlens/data/asn.tsv.gz;
  2. ensure an ipv4-addr observable with that value exists;
  3. ensure a located-at relationship observable -> Country exists.

Countries are matched by ISO alpha-2 code in x_opencti_aliases of existing
Country entities (OpenCTI Datasets connector). Nothing is modified or deleted;
only missing objects are created. Default mode is --count-only (no changes).
"""
import argparse
import gzip
import ipaddress
import json
import os
from pathlib import Path
import re
import time
import urllib.request

ASN_TSV = Path("/home/redos/trafficlens/data/asn.tsv.gz")
URL = os.environ.get("OPENCTI_URL", "http://127.0.0.1:8888") + "/graphql"
IPV4_PATTERN_RE = re.compile(r"\[ipv4-addr:value\s*=\s*'([0-9.]+)'\]")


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


def gql(query, variables=None, tolerate_errors=False):
    req = urllib.request.Request(
        URL,
        data=json.dumps({"query": query, "variables": variables or {}}).encode(),
        headers={"Content-Type": "application/json",
                 "Authorization": "Bearer " + TOKEN})
    with urllib.request.urlopen(req, timeout=120) as r:
        payload = json.load(r)
    if payload.get("errors") and not tolerate_errors:
        raise RuntimeError(json.dumps(payload["errors"], ensure_ascii=False)[:600])
    return payload.get("data"), payload.get("errors")


def load_asn_ranges():
    """asn.tsv.gz columns: start_ip, end_ip, asn, country_code, description."""
    ranges = []
    with gzip.open(ASN_TSV, "rt", encoding="utf-8", errors="replace") as fh:
        for line in fh:
            parts = line.rstrip("\n").split("\t")
            if len(parts) < 4:
                continue
            try:
                start = int(ipaddress.IPv4Address(parts[0]))
                end = int(ipaddress.IPv4Address(parts[1]))
            except ValueError:
                continue
            code = parts[3].strip().upper()
            ranges.append((start, end, code))
    ranges.sort()
    return ranges


def country_of(ip, ranges):
    target = int(ipaddress.IPv4Address(ip))
    lo, hi = 0, len(ranges) - 1
    while lo <= hi:
        mid = (lo + hi) // 2
        start, end, code = ranges[mid]
        if target < start:
            hi = mid - 1
        elif target > end:
            lo = mid + 1
        else:
            return code
    return None


def fetch_ipv4_indicators():
    out = {}
    after = None
    while True:
        data, _ = gql("""
query($after: ID) {
  indicators(first: 500, after: $after) {
    edges { node { id name pattern revoked } }
    pageInfo { hasNextPage endCursor }
  }
}""", {"after": after})
        for edge in data["indicators"]["edges"]:
            node = edge["node"]
            m = IPV4_PATTERN_RE.search(node["pattern"] or "")
            if m:
                out[m.group(1)] = node
        if not data["indicators"]["pageInfo"]["hasNextPage"]:
            break
        after = data["indicators"]["pageInfo"]["endCursor"]
    return out


def fetch_countries():
    """Country entities indexed by ISO alpha-2 alias."""
    out = {}
    after = None
    while True:
        data, _ = gql("""
query($after: ID) {
  countries(first: 500, after: $after) {
    edges { node { id name x_opencti_aliases } }
    pageInfo { hasNextPage endCursor }
  }
}""", {"after": after})
        for edge in data["countries"]["edges"]:
            node = edge["node"]
            for alias in node.get("x_opencti_aliases") or []:
                alias = alias.strip().upper()
                if len(alias) == 2:
                    out.setdefault(alias, node)
        if not data["countries"]["pageInfo"]["hasNextPage"]:
            break
        after = data["countries"]["pageInfo"]["endCursor"]
    return out


def fetch_observables():
    """Existing ipv4-addr observables indexed by value."""
    out = {}
    after = None
    while True:
        data, _ = gql("""
query($after: ID) {
  stixCyberObservables(first: 500, after: $after, types: ["IPv4-Addr"]) {
    edges { node { id observable_value } }
    pageInfo { hasNextPage endCursor }
  }
}""", {"after": after})
        for edge in data["stixCyberObservables"]["edges"]:
            node = edge["node"]
            out[node["observable_value"]] = node["id"]
        if not data["stixCyberObservables"]["pageInfo"]["hasNextPage"]:
            break
        after = data["stixCyberObservables"]["pageInfo"]["endCursor"]
    return out


def fetch_located_at():
    """Existing located-at relationships observable->Country as (fromId, toId)."""
    out = set()
    after = None
    while True:
        data, _ = gql("""
query($after: ID) {
  stixCoreRelationships(first: 500, after: $after, relationship_type: "located-at") {
    edges { node { fromId toId } }
    pageInfo { hasNextPage endCursor }
  }
}""", {"after": after})
        for edge in data["stixCoreRelationships"]["edges"]:
            out.add((edge["node"]["fromId"], edge["node"]["toId"]))
        if not data["stixCoreRelationships"]["pageInfo"]["hasNextPage"]:
            break
        after = data["stixCoreRelationships"]["pageInfo"]["endCursor"]
    return out


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--apply", action="store_true", help="create objects (default: count-only)")
    parser.add_argument("--report", help="write JSON report")
    args = parser.parse_args()

    ranges = load_asn_ranges()
    indicators = fetch_ipv4_indicators()
    countries = fetch_countries()

    per_country = {}
    unresolved = []
    for ip, node in indicators.items():
        code = country_of(ip, ranges)
        if not code or code == "NONE" or code not in countries:
            unresolved.append({"ip": ip, "code": code})
            continue
        per_country.setdefault(code, {"country": countries[code]["name"], "ips": []})
        per_country[code]["ips"].append(ip)

    report = {
        "mode": "apply" if args.apply else "count-only",
        "ipv4_indicators": len(indicators),
        "resolved": sum(len(v["ips"]) for v in per_country.values()),
        "unresolved": len(unresolved),
        "countries": len(per_country),
        "per_country": {k: {"country": v["country"], "count": len(v["ips"])}
                        for k, v in sorted(per_country.items(),
                                           key=lambda kv: -len(kv[1]["ips"]))},
    }

    if args.apply:
        observables = fetch_observables()
        located = fetch_located_at()
        report["created_observables"] = 0
        report["created_relationships"] = 0
        report["errors"] = []
        for code, info in per_country.items():
            country_id = countries[code]["id"]
            for ip in info["ips"]:
                obs_id = observables.get(ip)
                if not obs_id:
                    data, errors = gql("""
mutation($type: String!, $obs: IPv4AddrAddInput!) {
  stixCyberObservableAdd(type: $type, IPv4Addr: $obs) { id observable_value }
}""", {"type": "IPv4-Addr", "obs": {"value": ip}},
                                         tolerate_errors=True)
                    if errors or not data or not data["stixCyberObservableAdd"]:
                        report["errors"].append({"ip": ip, "stage": "observable",
                                                 "error": json.dumps(errors)[:300]})
                        continue
                    obs_id = data["stixCyberObservableAdd"]["id"]
                    observables[ip] = obs_id
                    report["created_observables"] += 1
                if (obs_id, country_id) not in located:
                    data, errors = gql("""
mutation($input: StixCoreRelationshipAddInput!) {
  stixCoreRelationshipAdd(input: $input) { id }
}""", {"input": {"relationship_type": "located-at",
                 "fromId": obs_id, "toId": country_id}},
                                         tolerate_errors=True)
                    if errors:
                        report["errors"].append({"ip": ip, "stage": "located-at",
                                                 "error": json.dumps(errors)[:300]})
                        continue
                    located.add((obs_id, country_id))
                    report["created_relationships"] += 1
                time.sleep(0.02)

    print(json.dumps(report, ensure_ascii=False, indent=2))
    if args.report:
        Path(args.report).write_text(
            json.dumps(report, ensure_ascii=False, indent=2) + "\n", encoding="utf-8")


if __name__ == "__main__":
    main()
