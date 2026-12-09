#!/usr/bin/env python3
"""Geo-enrich OpenCTI IP indicators to CITY level using GeoLite2-City.

For every OpenCTI indicator with an [ipv4-addr:value = 'X'] pattern:
  1. resolve city name, country ISO code and coordinates from
     ~/GeoLite2-City.mmdb (MaxMind GeoLite2, local offline lookup);
  2. ensure an ipv4-addr observable with that value exists;
  3. ensure a City entity (name + latitude/longitude) exists;
  4. ensure located-at relationships: observable -> City -> Country.

Cities are de-duplicated by (name, country ISO, coordinates rounded to 0.1
degree) against existing City entities. Countries are matched by ISO alpha-2
in x_opencti_aliases (same as enrich_ioc_geo.py). Nothing is modified or
deleted; only missing objects are created. Default mode is --count-only.

Requires: pip3 install --user maxminddb
"""
import argparse
import json
import os
from pathlib import Path
import re
import time
import urllib.request

import maxminddb

MMDB = Path(os.environ.get("GEOLITE_CITY_MMDB", str(Path.home() / "GeoLite2-City.mmdb")))
URL = os.environ.get("OPENCTI_URL", "http://127.0.0.1:8888") + "/graphql"
IPV4_PATTERN_RE = re.compile(r"\[ipv4-addr:value\s*=\s*'([0-9.]+)'\]")

# Reuse helpers from the country-level script (same directory).
import importlib.util

_spec = importlib.util.spec_from_file_location(
    "enrich_ioc_geo", Path(__file__).with_name("enrich_ioc_geo.py"))
_geo = importlib.util.module_from_spec(_spec)
_spec.loader.exec_module(_geo)

gql = _geo.gql
fetch_ipv4_indicators = _geo.fetch_ipv4_indicators
fetch_countries = _geo.fetch_countries
fetch_observables = _geo.fetch_observables
fetch_located_at = _geo.fetch_located_at


def city_of(reader, ip):
    """Return (city_name, country_iso, lat, lng) or None."""
    try:
        m = reader.get(ip)
    except ValueError:
        return None
    if not m:
        return None
    city = (m.get("city") or {}).get("names", {}).get("en")
    country = (m.get("country") or {}).get("iso_code")
    loc = m.get("location") or {}
    lat, lng = loc.get("latitude"), loc.get("longitude")
    if not city or lat is None or lng is None:
        return None
    return city, country, float(lat), float(lng)


def city_key(name, iso, lat, lng):
    return (name.strip().lower(), (iso or "").upper(), round(lat, 1), round(lng, 1))


def fetch_cities():
    """Existing City entities indexed by city_key."""
    out = {}
    after = None
    while True:
        data, _ = gql("""
query($after: ID) {
  cities(first: 500, after: $after) {
    edges { node { id name latitude longitude } }
    pageInfo { hasNextPage endCursor }
  }
}""", {"after": after})
        for edge in data["cities"]["edges"]:
            node = edge["node"]
            if node.get("latitude") is not None and node.get("longitude") is not None:
                key = (node["name"].strip().lower(), "",
                       round(node["latitude"], 1), round(node["longitude"], 1))
                out.setdefault(key, node["id"])
        if not data["cities"]["pageInfo"]["hasNextPage"]:
            break
        after = data["cities"]["pageInfo"]["endCursor"]
    return out


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--apply", action="store_true", help="create objects (default: count-only)")
    parser.add_argument("--report", help="write JSON report")
    args = parser.parse_args()

    reader = maxminddb.open_database(str(MMDB))
    indicators = fetch_ipv4_indicators()
    countries = fetch_countries()

    per_city = {}
    unresolved = []
    for ip in indicators:
        hit = city_of(reader, ip)
        if not hit:
            unresolved.append(ip)
            continue
        name, iso, lat, lng = hit
        key = city_key(name, iso, lat, lng)
        entry = per_city.setdefault(key, {
            "city": name, "country_iso": iso, "lat": lat, "lng": lng, "ips": []})
        entry["ips"].append(ip)

    report = {
        "mode": "apply" if args.apply else "count-only",
        "ipv4_indicators": len(indicators),
        "resolved": sum(len(v["ips"]) for v in per_city.values()),
        "unresolved": len(unresolved),
        "cities": len(per_city),
        "top_cities": [
            {"city": v["city"], "country": v["country_iso"], "count": len(v["ips"])}
            for v in sorted(per_city.values(), key=lambda v: -len(v["ips"]))[:20]],
    }

    if args.apply:
        observables = fetch_observables()
        cities = fetch_cities()
        located = fetch_located_at()
        report.update(created_observables=0, created_cities=0,
                      created_relationships=0, errors=[])
        for key, info in per_city.items():
            iso = (info["country_iso"] or "").upper()
            country_id = countries.get(iso, {}).get("id")
            # Existing-city index has no ISO component; match on name+coords.
            lookup = (key[0], "", key[2], key[3])
            city_id = cities.get(lookup)
            if not city_id:
                data, errors = gql("""
mutation($input: CityAddInput!) {
  cityAdd(input: $input) { id name }
}""", {"input": {"name": info["city"], "latitude": info["lat"],
                 "longitude": info["lng"]}}, tolerate_errors=True)
                if errors or not data or not data["cityAdd"]:
                    report["errors"].append({"city": info["city"], "stage": "cityAdd",
                                             "error": json.dumps(errors)[:300]})
                    continue
                city_id = data["cityAdd"]["id"]
                cities[lookup] = city_id
                report["created_cities"] += 1
                time.sleep(0.02)
            if country_id and (city_id, country_id) not in located:
                data, errors = gql("""
mutation($input: StixCoreRelationshipAddInput!) {
  stixCoreRelationshipAdd(input: $input) { id }
}""", {"input": {"relationship_type": "located-at",
                 "fromId": city_id, "toId": country_id}}, tolerate_errors=True)
                if not errors:
                    located.add((city_id, country_id))
                    report["created_relationships"] += 1
                time.sleep(0.02)
            for ip in info["ips"]:
                obs_id = observables.get(ip)
                if not obs_id:
                    data, errors = gql("""
mutation($type: String!, $obs: IPv4AddrAddInput!) {
  stixCyberObservableAdd(type: $type, IPv4Addr: $obs) { id }
}""", {"type": "IPv4-Addr", "obs": {"value": ip}}, tolerate_errors=True)
                    if errors or not data or not data["stixCyberObservableAdd"]:
                        report["errors"].append({"ip": ip, "stage": "observable",
                                                 "error": json.dumps(errors)[:300]})
                        continue
                    obs_id = data["stixCyberObservableAdd"]["id"]
                    observables[ip] = obs_id
                    report["created_observables"] += 1
                if (obs_id, city_id) not in located:
                    data, errors = gql("""
mutation($input: StixCoreRelationshipAddInput!) {
  stixCoreRelationshipAdd(input: $input) { id }
}""", {"input": {"relationship_type": "located-at",
                 "fromId": obs_id, "toId": city_id}}, tolerate_errors=True)
                    if errors:
                        report["errors"].append({"ip": ip, "stage": "located-at",
                                                 "error": json.dumps(errors)[:300]})
                        continue
                    located.add((obs_id, city_id))
                    report["created_relationships"] += 1
                time.sleep(0.02)

    print(json.dumps(report, ensure_ascii=False, indent=2))
    if args.report:
        Path(args.report).write_text(
            json.dumps(report, ensure_ascii=False, indent=2) + "\n", encoding="utf-8")


if __name__ == "__main__":
    main()
