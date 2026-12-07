#!/usr/bin/env python3
"""One-way import of active BlockBoard IOCs into OpenCTI.

The BlockBoard SQLite database is opened read-only. The script never calls the
BlockBoard API and never changes Keenetic. Dry-run is the default; use --apply
to create missing OpenCTI indicators. Existing STIX patterns are skipped.
"""

import argparse
import datetime as dt
import ipaddress
import json
import os
import re
import sqlite3
import sys
import time
import urllib.error
import urllib.request
from collections import Counter
from pathlib import Path

DOMAIN_RE = re.compile(
    r"^(?=.{4,253}$)([a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z]{2,63}$"
)
INDICATORS_QUERY = """
query($after: ID) {
  indicators(first: 500, after: $after) {
    edges { node { id pattern } }
    pageInfo { hasNextPage endCursor }
  }
}
"""
INDICATOR_ADD = """
mutation($input: IndicatorAddInput!) {
  indicatorAdd(input: $input) {
    id name pattern valid_from valid_until
  }
}
"""


def iso_utc(timestamp):
    return (
        dt.datetime.fromtimestamp(float(timestamp), dt.timezone.utc)
        .isoformat(timespec="milliseconds")
        .replace("+00:00", "Z")
    )


def normalize_block(row, now):
    """Return (entry, rejection_reason); entry contains a unique STIX pattern."""
    value = (row["indicator"] or "").strip()
    itype = (row["itype"] or "").strip().lower()
    if row["expires"] is not None and float(row["expires"]) <= now:
        return None, "expired"
    if itype == "ip":
        try:
            address = ipaddress.ip_address(value)
        except ValueError:
            return None, "invalid"
        value = str(address)
        stix_type = "ipv6-addr" if address.version == 6 else "ipv4-addr"
    elif itype == "domain":
        value = value.rstrip(".").lower()
        if not DOMAIN_RE.fullmatch(value):
            return None, "invalid"
        stix_type = "domain-name"
    else:
        return None, "unsupported_type"
    escaped = value.replace("\\", "\\\\").replace("'", "\\'")
    entry = dict(row)
    entry.update(
        value=value,
        itype=itype,
        pattern=f"[{stix_type}:value = '{escaped}']",
    )
    return entry, None


def load_blocks(db_path, now=None):
    """Read active rows without acquiring a SQLite write lock."""
    now = time.time() if now is None else now
    path = Path(db_path).expanduser().resolve()
    connection = sqlite3.connect(f"file:{path}?mode=ro", uri=True, timeout=30)
    connection.row_factory = sqlite3.Row
    try:
        rows = connection.execute(
            "SELECT id, indicator, itype, reason, source, created, expires, "
            "status, executor_msg FROM blocks WHERE active=1 ORDER BY created DESC"
        ).fetchall()
    finally:
        connection.close()

    stats = Counter(active_rows=len(rows))
    unique = {}
    for row in rows:
        entry, rejection = normalize_block(row, now)
        if rejection:
            stats[rejection] += 1
            continue
        stats["valid_rows"] += 1
        if entry["pattern"] in unique:
            stats["duplicate_rows"] += 1
            continue
        unique[entry["pattern"]] = entry
    stats["unique_iocs"] = len(unique)
    return list(unique.values()), stats


class OpenCTI:
    def __init__(self, url, token, timeout=90):
        self.url = url.rstrip("/") + "/graphql"
        self.token = token
        self.timeout = timeout

    def graphql(self, query, variables=None):
        request = urllib.request.Request(
            self.url,
            data=json.dumps({"query": query, "variables": variables or {}}).encode(),
            headers={
                "Content-Type": "application/json",
                "Authorization": "Bearer " + self.token,
            },
        )
        try:
            with urllib.request.urlopen(request, timeout=self.timeout) as response:
                payload = json.load(response)
        except urllib.error.HTTPError as error:
            body = error.read().decode("utf-8", errors="replace")[:2000]
            raise RuntimeError(f"OpenCTI HTTP {error.code}: {body}") from error
        if payload.get("errors"):
            raise RuntimeError(json.dumps(payload["errors"], ensure_ascii=False))
        return payload["data"]

    def existing_patterns(self):
        patterns = set()
        after = None
        while True:
            page = self.graphql(INDICATORS_QUERY, {"after": after})["indicators"]
            patterns.update(edge["node"]["pattern"] for edge in page["edges"])
            if not page["pageInfo"]["hasNextPage"]:
                return patterns
            after = page["pageInfo"]["endCursor"]

    def create(self, entry, score):
        reason = (entry["reason"] or "").strip()[:1000]
        source = (entry["source"] or "unknown").strip()[:300]
        status = (entry["status"] or "").strip()[:300]
        executor = (entry["executor_msg"] or "").strip()[:500]
        description = (
            f"Imported from BlockBoard active block #{entry['id']}.\n"
            f"BlockBoard source: {source}\n"
            f"Reason: {reason or 'not specified'}\n"
            f"BlockBoard status: {status or 'not specified'}\n"
            f"Executor: {executor or 'not specified'}"
        )
        input_data = {
            "name": f"BlockBoard {entry['itype'].upper()} {entry['value']}",
            "description": description,
            "pattern": entry["pattern"],
            "pattern_type": "stix",
            "x_opencti_score": score,
            "valid_from": iso_utc(entry["created"]),
        }
        if entry["expires"] is not None:
            input_data["valid_until"] = iso_utc(entry["expires"])
        created = self.graphql(INDICATOR_ADD, {"input": input_data})["indicatorAdd"]
        return self.ensure_validity(created, input_data)

    def ensure_validity(self, indicator, input_data):
        """Correct lifecycle-generated dates through the explicit field-patch API."""
        changes = []
        for key in ("valid_from", "valid_until"):
            if key in input_data and indicator.get(key) != input_data[key]:
                changes.append({"key": key, "value": [input_data[key]]})
        if not changes:
            return indicator
        patched = self.graphql(
            """
            mutation($id: ID!, $input: [EditInput!]!) {
              indicatorFieldPatch(id: $id, input: $input) {
                id valid_from valid_until
              }
            }
            """,
            {"id": indicator["id"], "input": changes},
        )["indicatorFieldPatch"]
        return {**indicator, **patched}


def write_report(path, report):
    if not path:
        return
    destination = Path(path).expanduser()
    destination.parent.mkdir(parents=True, exist_ok=True)
    temporary = destination.with_suffix(destination.suffix + ".tmp")
    temporary.write_text(
        json.dumps(report, ensure_ascii=False, indent=2) + "\n", encoding="utf-8"
    )
    temporary.replace(destination)


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--db", default=os.environ.get("BLOCKBOARD_DB", "/home/redos/blockboard/data/blockboard.db"))
    parser.add_argument("--url", default=os.environ.get("OPENCTI_URL", "http://127.0.0.1:8888"))
    parser.add_argument("--token", default=os.environ.get("OPENCTI_ADMIN_TOKEN") or os.environ.get("OPENCTI_TOKEN"))
    parser.add_argument("--score", type=int, default=50, help="Neutral default; BlockBoard does not store original feed confidence")
    parser.add_argument("--limit", type=int, default=0, help="Create at most N indicators; 0 means all candidates")
    parser.add_argument("--apply", action="store_true", help="Create missing indicators; default is dry-run")
    parser.add_argument("--report", help="Write a JSON report to this path")
    args = parser.parse_args(argv)
    if not args.token:
        parser.error("set OPENCTI_ADMIN_TOKEN or OPENCTI_TOKEN")
    if not 0 <= args.score <= 100:
        parser.error("--score must be between 0 and 100")
    if args.limit < 0:
        parser.error("--limit must not be negative")

    entries, stats = load_blocks(args.db)
    api = OpenCTI(args.url, args.token)
    existing = api.existing_patterns()
    stats["existing_opencti_patterns"] = len(existing)
    candidates = [entry for entry in entries if entry["pattern"] not in existing]
    stats["already_in_opencti"] = len(entries) - len(candidates)
    stats["candidates"] = len(candidates)
    selected = candidates[: args.limit] if args.limit else candidates
    stats["selected"] = len(selected)
    report = {
        "mode": "apply" if args.apply else "dry-run",
        "database": str(Path(args.db).expanduser()),
        "score_for_new_indicators": args.score,
        "stats": dict(stats),
        "sample": [
            {key: entry[key] for key in ("id", "value", "itype", "source", "pattern")}
            for entry in selected[:10]
        ],
        "created": [],
        "failed": None,
    }
    print("PLAN " + json.dumps(report["stats"], ensure_ascii=False), flush=True)
    print("SAMPLE " + json.dumps(report["sample"], ensure_ascii=False), flush=True)

    if args.apply:
        for index, entry in enumerate(selected, 1):
            try:
                created = api.create(entry, args.score)
            except Exception as error:
                # Do not blindly retry: a timed-out mutation may have succeeded.
                report["failed"] = {"block_id": entry["id"], "error": str(error)}
                write_report(args.report, report)
                print("FAILED " + json.dumps(report["failed"], ensure_ascii=False), flush=True)
                return 1
            report["created"].append(
                {"block_id": entry["id"], "indicator_id": created["id"], "pattern": created["pattern"]}
            )
            if index % 50 == 0 or index == len(selected):
                print(f"PROGRESS created={index}/{len(selected)}", flush=True)
            time.sleep(0.05)
        report["stats"]["created"] = len(report["created"])
    write_report(args.report, report)
    print("DONE " + json.dumps({"created": len(report["created"]), "failed": report["failed"]}, ensure_ascii=False), flush=True)
    return 0


if __name__ == "__main__":
    sys.exit(main())
