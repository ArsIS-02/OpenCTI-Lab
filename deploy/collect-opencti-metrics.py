#!/usr/bin/env python3
"""Collect read-only OpenCTI metrics for node_exporter's textfile collector."""

import argparse
import datetime as dt
import json
import os
from pathlib import Path
import re
import ssl
import subprocess
import sys
import time
import urllib.request

HOME = Path.home()
OPENCTI_DIR = HOME / "opencti"
MONITORING_DIR = OPENCTI_DIR / "monitoring"
DEFAULT_OUTPUT = "/var/lib/node_exporter/textfile/opencti.prom"
CONTAINERS = (
    "opencti_opencti_1",
    "opencti_worker_1",
    "opencti_connector-opencti_1",
    "opencti_connector-mitre_1",
    "opencti_opensearch_1",
    "opencti_redis_1",
    "opencti_rabbitmq_1",
    "opencti_minio_1",
)
AUDIT_STATS = (
    "unique_iocs",
    "inactive_unique_iocs",
    "managed_opencti",
    "external_existing",
    "create_candidates",
    "update_candidates",
    "reactivation_candidates",
    "revoke_candidates",
    "unchanged",
    "conflicts",
    "missing_from_blockboard",
)
OPENSEARCH_STATUS = {"green": 0, "yellow": 1, "red": 2}
INDICATORS_QUERY = """
query MonitoringIndicators($after: ID) {
  indicators(first: 500, after: $after) {
    pageInfo { globalCount hasNextPage endCursor }
    edges { node { id revoked valid_until } }
  }
}
"""


def parse_env_file(path):
    """Read simple KEY=VALUE credential files without executing them."""
    result = {}
    for raw in Path(path).read_text(encoding="utf-8").splitlines():
        line = raw.strip()
        if not line or line.startswith("#"):
            continue
        if line.startswith("export "):
            line = line[7:].lstrip()
        if "=" not in line:
            continue
        key, value = line.split("=", 1)
        value = value.strip()
        if len(value) >= 2 and value[0] == value[-1] and value[0] in "\"'":
            value = value[1:-1]
        result[key.strip()] = value
    return result


def parse_timestamp(value):
    if not value:
        return 0
    try:
        return dt.datetime.fromisoformat(value.replace("Z", "+00:00")).timestamp()
    except (TypeError, ValueError):
        return 0


def run_command(args, timeout=30, env=None):
    return subprocess.run(
        args,
        check=True,
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        text=True,
        timeout=timeout,
        env=env,
    )


def graphql(url, token, query, variables=None, timeout=30):
    request = urllib.request.Request(
        url.rstrip("/") + "/graphql",
        data=json.dumps({"query": query, "variables": variables or {}}).encode(),
        headers={
            "Content-Type": "application/json",
            "Authorization": "Bearer " + token,
            "User-Agent": "opencti-readonly-metrics/1.0",
        },
    )
    with urllib.request.urlopen(request, timeout=timeout, context=ssl.create_default_context()) as response:
        payload = json.load(response)
    if payload.get("errors"):
        messages = "; ".join(item.get("message", "unknown") for item in payload["errors"])
        raise RuntimeError("GraphQL: " + messages)
    return payload.get("data") or {}


def collect_indicators(url, token, now=None):
    """Read all indicators once and classify them locally."""
    now = time.time() if now is None else now
    after = None
    total = None
    counts = {"active": 0, "expired": 0, "revoked": 0}
    seen = 0
    while True:
        data = graphql(url, token, INDICATORS_QUERY, {"after": after})
        connection = data["indicators"]
        page = connection["pageInfo"]
        total = page["globalCount"]
        for edge in connection["edges"]:
            node = edge["node"]
            valid_until = parse_timestamp(node.get("valid_until"))
            if node.get("revoked"):
                counts["revoked"] += 1
            elif valid_until and valid_until <= now:
                counts["expired"] += 1
            else:
                counts["active"] += 1
            seen += 1
        if not page.get("hasNextPage"):
            break
        after = page.get("endCursor")
        if not after:
            raise RuntimeError("GraphQL pagination did not return endCursor")
    if seen != total:
        raise RuntimeError(f"Indicator count changed during pagination: {seen} != {total}")
    return total, counts


class Registry:
    def __init__(self):
        self.families = {}

    def add(self, name, value, help_text, kind="gauge", labels=None):
        family = self.families.setdefault(
            name, {"help": help_text, "type": kind, "samples": []}
        )
        labels = labels or {}
        rendered = ""
        if labels:
            rendered = "{" + ",".join(
                f'{key}="{escape_label(str(labels[key]))}"' for key in sorted(labels)
            ) + "}"
        if isinstance(value, bool):
            value = int(value)
        family["samples"].append(f"{name}{rendered} {value}")

    def render(self):
        output = []
        for name in sorted(self.families):
            family = self.families[name]
            output.extend((f"# HELP {name} {family['help']}", f"# TYPE {name} {family['type']}"))
            output.extend(family["samples"])
        return "\n".join(output) + "\n"


def escape_label(value):
    return value.replace("\\", "\\\\").replace("\n", "\\n").replace('"', '\\"')


def write_json(path, payload, mode=0o600):
    path = Path(path)
    temporary = path.with_name(path.name + f".tmp.{os.getpid()}")
    temporary.write_text(json.dumps(payload, ensure_ascii=False, indent=2) + "\n", encoding="utf-8")
    os.chmod(temporary, mode)
    os.replace(temporary, path)


def read_json(path, default=None):
    try:
        return json.loads(Path(path).read_text(encoding="utf-8"))
    except (FileNotFoundError, json.JSONDecodeError, OSError):
        return {} if default is None else default


def collect_containers(registry):
    result = run_command(["podman", "inspect", *CONTAINERS], timeout=40)
    objects = json.loads(result.stdout)
    for obj in objects:
        name = obj.get("Name", "").lstrip("/")
        state = obj.get("State") or {}
        registry.add("opencti_container_up", state.get("Status") == "running",
                     "Whether an OpenCTI container is running", labels={"container": name})
        registry.add("opencti_container_restarts", obj.get("RestartCount", 0),
                     "OpenCTI container restart counter", kind="counter", labels={"container": name})
        health = (state.get("Health") or {}).get("Status")
        if health:
            registry.add("opencti_container_healthy", health == "healthy",
                         "Whether an OpenCTI container healthcheck is healthy", labels={"container": name})
    registry.add("opencti_containers_source_up", 1, "Whether container inspection succeeded")


def collect_rabbitmq(registry):
    result = run_command([
        "podman", "exec", "opencti_rabbitmq_1", "rabbitmqctl", "list_queues",
        "--formatter", "json", "name", "messages", "consumers",
    ], timeout=40)
    queues = json.loads(result.stdout)
    for queue in queues:
        labels = {"queue": queue["name"]}
        registry.add("opencti_rabbitmq_queue_messages", queue.get("messages", 0),
                     "Messages ready in an OpenCTI RabbitMQ queue", labels=labels)
        registry.add("opencti_rabbitmq_queue_consumers", queue.get("consumers", 0),
                     "Consumers attached to an OpenCTI RabbitMQ queue", labels=labels)
    registry.add("opencti_rabbitmq_up", 1, "Whether RabbitMQ queue inspection succeeded")


def collect_opensearch(registry):
    command = (
        'curl -fsS --max-time 20 '
        '--cacert /usr/share/opensearch/config/security/root-ca.pem '
        '-u "admin:$OPENSEARCH_ADMIN_PASSWORD" '
        'https://localhost:9200/_cluster/health'
    )
    result = run_command(["podman", "exec", "opencti_opensearch_1", "sh", "-c", command], timeout=35)
    health = json.loads(result.stdout)
    registry.add("opencti_opensearch_up", 1, "Whether the OpenSearch health query succeeded")
    registry.add("opencti_opensearch_cluster_status", OPENSEARCH_STATUS.get(health.get("status"), 3),
                 "OpenSearch status: 0 green, 1 yellow, 2 red, 3 unknown")
    for key, metric in (
        ("number_of_nodes", "nodes"),
        ("number_of_data_nodes", "data_nodes"),
        ("active_shards", "active_shards"),
        ("active_primary_shards", "active_primary_shards"),
        ("unassigned_shards", "unassigned_shards"),
        ("number_of_pending_tasks", "pending_tasks"),
        ("active_shards_percent_as_number", "active_shards_percent"),
    ):
        registry.add("opencti_opensearch_" + metric, health.get(key, 0),
                     "OpenSearch cluster health field " + key)


def audit_is_due(state, now, interval):
    return now - float(state.get("audit_last_attempt", 0)) >= interval


def run_blockboard_audit(state, now):
    """Run the existing audit mode only; never call --apply or write its state file."""
    monitoring = MONITORING_DIR
    report = monitoring / "blockboard-audit.json"
    temporary = monitoring / f"blockboard-audit.tmp.{os.getpid()}.json"
    credentials = parse_env_file(OPENCTI_DIR / "SYNC_CREDENTIALS.txt")
    env = os.environ.copy()
    env.pop("OPENCTI_ADMIN_TOKEN", None)
    env["OPENCTI_TOKEN"] = credentials["OPENCTI_TOKEN"]
    env["OPENCTI_URL"] = credentials.get("OPENCTI_URL", "https://opencti.apps.monitoring.test")
    state["audit_last_attempt"] = now
    try:
        result = run_command([
            "/usr/bin/python3", str(OPENCTI_DIR / "sync_blockboard_opencti.py"),
            "--audit", "--report", str(temporary),
        ], timeout=180, env=env)
        payload = read_json(temporary)
        if not payload or payload.get("mode") != "audit" or payload.get("failed") is not None:
            raise RuntimeError("Audit did not return a successful audit report")
        write_json(report, payload)
        state["audit_last_success"] = now
        state["audit_success"] = 1
        state["audit_stats"] = payload.get("stats") or {}
        state["audit_error"] = ""
        if result.stderr:
            print(result.stderr[-1000:], file=sys.stderr)
    except (subprocess.CalledProcessError, subprocess.TimeoutExpired, KeyError, RuntimeError, OSError) as error:
        state["audit_success"] = 0
        state["audit_error"] = type(error).__name__
        print("BlockBoard audit failed: " + type(error).__name__, file=sys.stderr)
    finally:
        try:
            temporary.unlink()
        except FileNotFoundError:
            pass


def collect_audit_metrics(registry, state):
    registry.add("opencti_blockboard_audit_success", state.get("audit_success", 0),
                 "Whether the latest scheduled read-only BlockBoard audit succeeded")
    registry.add("opencti_blockboard_audit_last_attempt_timestamp_seconds",
                 state.get("audit_last_attempt", 0), "Last BlockBoard audit attempt")
    registry.add("opencti_blockboard_audit_last_success_timestamp_seconds",
                 state.get("audit_last_success", 0), "Last successful BlockBoard audit")
    stats = state.get("audit_stats") or {}
    for key in AUDIT_STATS:
        registry.add("opencti_blockboard_audit_objects", stats.get(key, 0),
                     "Objects in the latest successful BlockBoard audit", labels={"kind": key})


def collect_sync_metrics(registry):
    state = read_json(OPENCTI_DIR / "blockboard-sync-state.json")
    timestamp = parse_timestamp(state.get("last_successful_sync"))
    registry.add("opencti_blockboard_sync_state_present", bool(state),
                 "Whether a BlockBoard apply state file exists")
    registry.add("opencti_blockboard_last_successful_sync_timestamp_seconds", timestamp,
                 "Last complete BlockBoard apply recorded by the synchronizer; zero means none")


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--output", default=os.environ.get("OPENCTI_METRICS_OUTPUT", DEFAULT_OUTPUT))
    parser.add_argument("--audit-interval", type=int, default=900)
    parser.add_argument("--skip-audit", action="store_true", help="Skip audit for local diagnostics")
    args = parser.parse_args(argv)
    started = time.time()
    registry = Registry()
    MONITORING_DIR.mkdir(parents=True, exist_ok=True)
    state_path = MONITORING_DIR / "monitoring-state.json"
    state = read_json(state_path)
    core = {}

    try:
        credentials = parse_env_file(OPENCTI_DIR / "TRAFFICLENS_CREDENTIALS.txt")
        query_started = time.time()
        total, counts = collect_indicators(
            "https://opencti.apps.monitoring.test", credentials["TL_OPENCTI_TOKEN"]
        )
        registry.add("opencti_graphql_up", 1, "Whether the read-only OpenCTI GraphQL query succeeded")
        registry.add("opencti_graphql_query_duration_seconds", time.time() - query_started,
                     "Duration of the read-only indicator collection")
        registry.add("opencti_indicators_total", total, "Total indicators returned by OpenCTI")
        for category, value in counts.items():
            registry.add("opencti_indicators", value, "Indicators by lifecycle state",
                         labels={"state": category})
        core["graphql"] = True
    except (OSError, KeyError, RuntimeError, subprocess.SubprocessError, json.JSONDecodeError) as error:
        registry.add("opencti_graphql_up", 0, "Whether the read-only OpenCTI GraphQL query succeeded")
        core["graphql"] = False
        print("GraphQL collection failed: " + type(error).__name__, file=sys.stderr)

    for name, function in (
        ("containers", collect_containers),
        ("rabbitmq", collect_rabbitmq),
        ("opensearch", collect_opensearch),
    ):
        try:
            function(registry)
            core[name] = True
        except (OSError, subprocess.SubprocessError, json.JSONDecodeError, KeyError, RuntimeError) as error:
            core[name] = False
            metric = {"containers": "opencti_containers_source_up",
                      "rabbitmq": "opencti_rabbitmq_up",
                      "opensearch": "opencti_opensearch_up"}[name]
            registry.add(metric, 0, "Whether this read-only metric source succeeded")
            print(name + " collection failed: " + type(error).__name__, file=sys.stderr)

    if not args.skip_audit and audit_is_due(state, started, args.audit_interval):
        run_blockboard_audit(state, started)
    collect_audit_metrics(registry, state)
    collect_sync_metrics(registry)

    collection_success = all(core.values())
    if collection_success:
        state["last_collection_success"] = started
    state["last_collection_attempt"] = started
    registry.add("opencti_monitoring_collection_success", collection_success,
                 "Whether all core read-only metric sources succeeded")
    registry.add("opencti_monitoring_last_attempt_timestamp_seconds", started,
                 "Last metrics collection attempt")
    registry.add("opencti_monitoring_last_success_timestamp_seconds",
                 state.get("last_collection_success", 0), "Last fully successful metrics collection")
    registry.add("opencti_monitoring_collection_duration_seconds", time.time() - started,
                 "Duration of the metrics collection")

    MONITORING_DIR.mkdir(parents=True, exist_ok=True)
    write_json(state_path, state)
    output = Path(args.output)
    output.parent.mkdir(parents=True, exist_ok=True)
    temporary = output.with_name(output.name + f".tmp.{os.getpid()}")
    temporary.write_text(registry.render(), encoding="utf-8")
    os.chmod(temporary, 0o644)
    os.replace(temporary, output)
    failed = ",".join(name for name, ok in core.items() if not ok) or "none"
    print(f"OPENCTI_METRICS_WRITTEN core_success={int(collection_success)} failed={failed}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
