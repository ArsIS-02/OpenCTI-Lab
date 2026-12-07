#!/usr/bin/env python3
"""One-way lifecycle sync of BlockBoard IOCs into OpenCTI.

BlockBoard SQLite is opened read-only. The script never calls the BlockBoard API
and never changes Keenetic. Dry-run is the default; --audit is an explicit
read-only full review and --apply performs the planned changes.

Only indicators created by this importer are updated or revoked. Existing
indicators from other sources are never adopted. Inactive/expired BlockBoard
rows cause revocation; a managed indicator missing from the database entirely
is reported but left untouched as a safeguard against a replaced/empty DB.
"""

import argparse
import datetime as dt
import fcntl
import ipaddress
import json
import os
import re
import sqlite3
import sys
import time
import urllib.error
import urllib.request
from collections import Counter, defaultdict
from contextlib import contextmanager
from pathlib import Path

DOMAIN_RE = re.compile(
    r"^(?=.{4,253}$)([a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z]{2,63}$"
)
MANAGED_MARKER = "Imported from BlockBoard active block #"
INDICATORS_QUERY = """
query($after: ID) {
  indicators(first: 500, after: $after) {
    edges { node {
      id name description pattern x_opencti_score valid_from valid_until revoked
    } }
    pageInfo { hasNextPage endCursor }
  }
}
"""
INDICATOR_ADD = """
mutation($input: IndicatorAddInput!) {
  indicatorAdd(input: $input) {
    id name description pattern x_opencti_score valid_from valid_until revoked
  }
}
"""
INDICATOR_PATCH = """
mutation($id: ID!, $input: [EditInput!]!) {
  indicatorFieldPatch(id: $id, input: $input) {
    id name description pattern x_opencti_score valid_from valid_until revoked
  }
}
"""
ACTION_REPORT_KEYS = {
    "create": "created",
    "update": "updated",
    "reactivate": "reactivated",
    "revoke": "revoked",
}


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


def load_snapshot(db_path, now=None):
    """Load one consistent read-only snapshot and choose the latest row per IOC."""
    now = time.time() if now is None else now
    path = Path(db_path).expanduser().resolve()
    connection = sqlite3.connect(f"file:{path}?mode=ro", uri=True, timeout=30)
    connection.row_factory = sqlite3.Row
    try:
        rows = connection.execute(
            "SELECT id, indicator, itype, reason, source, created, expires, "
            "active, status, executor_msg FROM blocks WHERE active IN (0, 1) "
            "ORDER BY created DESC, id DESC"
        ).fetchall()
    finally:
        connection.close()

    stats = Counter()
    latest = {}
    for row in rows:
        is_active = bool(row["active"])
        stats["active_rows" if is_active else "inactive_rows"] += 1
        entry, rejection = normalize_block(row, now)
        if rejection:
            if is_active:
                stats[rejection] += 1
            else:
                stats["inactive_" + rejection] += 1
            continue
        if is_active:
            stats["valid_rows"] += 1
            if entry["expires"] is not None and float(entry["expires"]) <= now:
                stats["expired"] += 1
        if entry["pattern"] in latest:
            stats["duplicate_rows" if is_active else "inactive_duplicate_rows"] += 1
            continue
        latest[entry["pattern"]] = entry

    active = {}
    inactive = {}
    for pattern, entry in latest.items():
        expired = entry["expires"] is not None and float(entry["expires"]) <= now
        if entry["active"] and not expired:
            active[pattern] = entry
        else:
            # An inactive or expired latest row is evidence for revocation.
            inactive[pattern] = entry
    stats["unique_iocs"] = len(active)
    stats["inactive_unique_iocs"] = len(inactive)
    return active, inactive, stats


def load_blocks(db_path, now=None):
    """Backward-compatible active IOC view used by the original verifier."""
    active, _, stats = load_snapshot(db_path, now)
    return list(active.values()), stats


def build_description(entry):
    reason = (entry["reason"] or "").strip()[:1000]
    source = (entry["source"] or "unknown").strip()[:300]
    status = (entry["status"] or "").strip()[:300]
    executor = (entry["executor_msg"] or "").strip()[:500]
    return (
        f"{MANAGED_MARKER}{entry['id']}.\n"
        f"BlockBoard source: {source}\n"
        f"Reason: {reason or 'not specified'}\n"
        f"BlockBoard status: {status or 'not specified'}\n"
        f"Executor: {executor or 'not specified'}"
    )


def expected_validity(entry):
    return {
        "valid_from": iso_utc(entry["created"]),
        "valid_until": iso_utc(entry["expires"]) if entry["expires"] is not None else None,
    }


def is_managed(node):
    return MANAGED_MARKER in (node.get("description") or "")


def edit_value(value):
    if value is None:
        return []
    if isinstance(value, bool):
        return ["true" if value else "false"]
    return [str(value)]


def desired_changes(node, entry, score):
    expected = {
        "name": f"BlockBoard {entry['itype'].upper()} {entry['value']}",
        "description": build_description(entry),
        **expected_validity(entry),
    }
    changes = [
        {"key": key, "value": edit_value(value)}
        for key, value in expected.items()
        if node.get(key) != value
    ]
    if node.get("revoked"):
        # Supplying score together with revoke=false avoids a decay-dependent
        # restoration score. Validity is verified again after this patch.
        changes.extend([
            {"key": "revoked", "value": ["false"]},
            {"key": "x_opencti_score", "value": [str(score)]},
        ])
    return changes


def action_summary(action):
    return {
        "action": action["action"],
        "block_id": action["entry"]["id"],
        "value": action["entry"]["value"],
        "pattern": action["entry"]["pattern"],
        "indicator_id": action.get("node", {}).get("id"),
        "fields": [change["key"] for change in action.get("changes", [])],
    }


def build_plan(active, inactive, nodes, score):
    by_pattern = defaultdict(list)
    for node in nodes:
        by_pattern[node["pattern"]].append(node)

    actions = []
    unchanged = []
    external = []
    conflicts = []
    active_existing = 0

    for pattern, entry in active.items():
        matches = by_pattern.get(pattern, [])
        if len(matches) > 1:
            conflicts.append({"pattern": pattern, "indicator_ids": [n["id"] for n in matches]})
            continue
        if not matches:
            actions.append({"action": "create", "entry": entry})
            continue
        node = matches[0]
        active_existing += 1
        if not is_managed(node):
            external.append({"pattern": pattern, "indicator_id": node["id"]})
            continue
        changes = desired_changes(node, entry, score)
        if changes:
            actions.append({
                "action": "reactivate" if node.get("revoked") else "update",
                "entry": entry,
                "node": node,
                "changes": changes,
            })
        else:
            unchanged.append({"pattern": pattern, "indicator_id": node["id"]})

    for pattern, entry in inactive.items():
        if pattern in active:
            continue
        matches = by_pattern.get(pattern, [])
        if len(matches) != 1 or not is_managed(matches[0]):
            continue
        node = matches[0]
        if not node.get("revoked"):
            actions.append({
                "action": "revoke",
                "entry": entry,
                "node": node,
                "changes": [{"key": "revoked", "value": ["true"]}],
            })

    managed_missing = []
    for node in nodes:
        if is_managed(node) and node["pattern"] not in active and node["pattern"] not in inactive:
            managed_missing.append({"pattern": node["pattern"], "indicator_id": node["id"]})

    duplicate_patterns = sum(1 for matches in by_pattern.values() if len(matches) > 1)
    stats = {
        "existing_opencti_patterns": len(by_pattern),
        "managed_opencti": sum(is_managed(node) for node in nodes),
        "already_in_opencti": active_existing,
        "external_existing": len(external),
        "unchanged": len(unchanged),
        "duplicate_patterns": duplicate_patterns,
        "conflicts": len(conflicts),
        "missing_from_blockboard": len(managed_missing),
        "candidates": len(actions),
    }
    for action_name in ACTION_REPORT_KEYS:
        stats[action_name + "_candidates"] = sum(a["action"] == action_name for a in actions)
    return {
        "actions": actions,
        "unchanged": unchanged,
        "external": external,
        "conflicts": conflicts,
        "managed_missing": managed_missing,
        "stats": stats,
    }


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

    def existing_indicators(self):
        nodes = []
        after = None
        while True:
            page = self.graphql(INDICATORS_QUERY, {"after": after})["indicators"]
            nodes.extend(edge["node"] for edge in page["edges"])
            if not page["pageInfo"]["hasNextPage"]:
                return nodes
            after = page["pageInfo"]["endCursor"]

    def existing_patterns(self):
        """Compatibility helper for older read-only verification scripts."""
        return {node["pattern"] for node in self.existing_indicators()}

    def create(self, entry, score):
        input_data = {
            "name": f"BlockBoard {entry['itype'].upper()} {entry['value']}",
            "description": build_description(entry),
            "pattern": entry["pattern"],
            "pattern_type": "stix",
            "x_opencti_score": score,
            "valid_from": expected_validity(entry)["valid_from"],
        }
        if entry["expires"] is not None:
            input_data["valid_until"] = expected_validity(entry)["valid_until"]
        created = self.graphql(INDICATOR_ADD, {"input": input_data})["indicatorAdd"]
        # For a permanent block valid_until must be cleared if decay generated it.
        return self.ensure_validity(created, expected_validity(entry))

    def patch(self, indicator_id, changes):
        return self.graphql(
            INDICATOR_PATCH, {"id": indicator_id, "input": changes}
        )["indicatorFieldPatch"]

    def ensure_validity(self, indicator, input_data):
        """Correct lifecycle-generated dates through the explicit field-patch API."""
        changes = []
        for key in ("valid_from", "valid_until"):
            if key in input_data and indicator.get(key) != input_data[key]:
                changes.append({"key": key, "value": edit_value(input_data[key])})
        if changes:
            patched = self.patch(indicator["id"], changes)
            indicator = {**indicator, **patched}
        for key in ("valid_from", "valid_until"):
            if key in input_data and indicator.get(key) != input_data[key]:
                raise RuntimeError(f"OpenCTI did not preserve {key} for {indicator['id']}")
        return indicator

    def apply_action(self, action, score):
        if action["action"] == "create":
            return self.create(action["entry"], score)
        result = self.patch(action["node"]["id"], action["changes"])
        if action["action"] in ("update", "reactivate"):
            result = self.ensure_validity(result, expected_validity(action["entry"]))
        expected_revoked = action["action"] == "revoke"
        if bool(result.get("revoked")) != expected_revoked:
            raise RuntimeError(f"Unexpected revoked state for {result['id']}: {result.get('revoked')}")
        return result


class AlreadyRunning(RuntimeError):
    pass


@contextmanager
def exclusive_lock(path):
    destination = Path(path).expanduser()
    destination.parent.mkdir(parents=True, exist_ok=True)
    descriptor = os.open(destination, os.O_CREAT | os.O_RDWR, 0o600)
    try:
        os.fchmod(descriptor, 0o600)
        try:
            fcntl.flock(descriptor, fcntl.LOCK_EX | fcntl.LOCK_NB)
        except BlockingIOError as error:
            raise AlreadyRunning(f"Another sync holds lock: {destination}") from error
        yield
    finally:
        os.close(descriptor)


def write_json(path, document):
    if not path:
        return
    destination = Path(path).expanduser()
    destination.parent.mkdir(parents=True, exist_ok=True)
    temporary = destination.with_suffix(destination.suffix + ".tmp")
    temporary.write_text(
        json.dumps(document, ensure_ascii=False, indent=2) + "\n", encoding="utf-8"
    )
    temporary.replace(destination)


def write_report(path, report):
    write_json(path, report)


def build_state(active, observed_at, complete):
    state = {
        "version": 1,
        "last_apply": observed_at,
        "complete": complete,
        "patterns": {
            pattern: {"block_id": entry["id"], "last_seen": observed_at}
            for pattern, entry in active.items()
        },
    }
    if complete:
        state["last_successful_sync"] = observed_at
    return state


def run(args):
    observed_at = iso_utc(time.time())
    active, inactive, block_stats = load_snapshot(args.db)
    api = OpenCTI(args.url, args.token)
    plan = build_plan(active, inactive, api.existing_indicators(), args.score)
    stats = {**dict(block_stats), **plan["stats"]}
    actions = plan["actions"]
    selected = actions[: args.limit] if args.limit else actions
    stats["selected"] = len(selected)
    mode = "apply" if args.apply else ("audit" if args.audit else "dry-run")
    report = {
        "mode": mode,
        "observed_at": observed_at,
        "database": str(Path(args.db).expanduser()),
        "score_for_new_and_reactivated_indicators": args.score,
        "stats": stats,
        "sample": [action_summary(action) for action in selected[:10]],
        "conflicts": plan["conflicts"],
        "external_existing": plan["external"],
        "missing_from_blockboard": plan["managed_missing"],
        "state": {"path": str(Path(args.state).expanduser()), "written": False},
        "created": [],
        "updated": [],
        "reactivated": [],
        "revoked": [],
        "failed": None,
    }
    print("PLAN " + json.dumps(stats, ensure_ascii=False), flush=True)
    print("SAMPLE " + json.dumps(report["sample"], ensure_ascii=False), flush=True)

    if not args.apply:
        write_report(args.report, report)
        print("DONE " + json.dumps({"candidates": len(actions), "failed": None}), flush=True)
        return 0

    for index, action in enumerate(selected, 1):
        try:
            result = api.apply_action(action, args.score)
        except Exception as error:
            # A timed-out mutation may have succeeded: never blindly retry it.
            report["failed"] = {**action_summary(action), "error": str(error)}
            write_report(args.report, report)
            print("FAILED " + json.dumps(report["failed"], ensure_ascii=False), flush=True)
            return 1
        record = {**action_summary(action), "indicator_id": result["id"]}
        report[ACTION_REPORT_KEYS[action["action"]]].append(record)
        if index % 50 == 0 or index == len(selected):
            print(f"PROGRESS applied={index}/{len(selected)}", flush=True)
        time.sleep(0.05)

    for action_name in ACTION_REPORT_KEYS:
        stats[ACTION_REPORT_KEYS[action_name]] = len(report[ACTION_REPORT_KEYS[action_name]])
    complete = len(selected) == len(actions) and not plan["conflicts"]
    try:
        write_json(args.state, build_state(active, observed_at, complete))
        report["state"]["written"] = True
        report["state"]["complete"] = complete
        report["state"]["last_seen_count"] = len(active)
    except Exception as error:
        report["failed"] = {"action": "write_state", "error": str(error)}
        write_report(args.report, report)
        print("FAILED " + json.dumps(report["failed"], ensure_ascii=False), flush=True)
        return 1
    write_report(args.report, report)
    print("DONE " + json.dumps({
        "created": stats["created"],
        "updated": stats["updated"],
        "reactivated": stats["reactivated"],
        "revoked": stats["revoked"],
        "failed": None,
    }), flush=True)
    return 0


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--db", default=os.environ.get("BLOCKBOARD_DB", "/home/redos/blockboard/data/blockboard.db"))
    parser.add_argument("--url", default=os.environ.get("OPENCTI_URL", "http://127.0.0.1:8888"))
    parser.add_argument("--token", default=os.environ.get("OPENCTI_ADMIN_TOKEN") or os.environ.get("OPENCTI_TOKEN"))
    parser.add_argument("--score", type=int, default=50, help="Neutral score for new and reactivated indicators")
    parser.add_argument("--limit", type=int, default=0, help="Apply at most N actions; 0 means all candidates")
    mode = parser.add_mutually_exclusive_group()
    mode.add_argument("--apply", action="store_true", help="Apply planned changes; default is dry-run")
    mode.add_argument("--audit", action="store_true", help="Explicit read-only full review; never writes OpenCTI or state")
    parser.add_argument("--report", help="Write a JSON report to this path")
    parser.add_argument("--state", default=os.environ.get("BLOCKBOARD_SYNC_STATE", "~/opencti/blockboard-sync-state.json"))
    parser.add_argument("--lock", default=os.environ.get("BLOCKBOARD_SYNC_LOCK", "~/opencti/blockboard-sync.lock"))
    args = parser.parse_args(argv)
    if not args.token:
        parser.error("set OPENCTI_ADMIN_TOKEN or OPENCTI_TOKEN")
    if not 0 <= args.score <= 100:
        parser.error("--score must be between 0 and 100")
    if args.limit < 0:
        parser.error("--limit must not be negative")

    try:
        with exclusive_lock(args.lock):
            return run(args)
    except AlreadyRunning as error:
        report = {"mode": "apply" if args.apply else "audit", "failed": {"action": "lock", "error": str(error)}}
        write_report(args.report, report)
        print("FAILED " + json.dumps(report["failed"], ensure_ascii=False), flush=True)
        return 2


if __name__ == "__main__":
    sys.exit(main())
