#!/usr/bin/env python3
"""Link one verified TrafficLens/IRIS observation to an OpenCTI indicator.

The manifest must prove that the indicator, TrafficLens job and IRIS alert
belong to the same observation. The default mode is dry-run. --apply creates
only missing external references, their indicator links, one real System
identity when needed, and positive STIX sighting evidence. OpenCTI can merge
independent observations of one indicator/System pair into an existing sighting.

This tool does not create indicators, change scores/revoked/TTL, attribute
threat actors, call BlockBoard/Keenetic, or retry failed mutations blindly.
"""

import argparse
import copy
import datetime as dt
import ipaddress
import json
import os
from pathlib import Path
import re
import sys
import urllib.error
import urllib.parse
import urllib.request

DOMAIN_RE = re.compile(
    r"^(?=.{4,253}$)([a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z]{2,63}$"
)
MAX_ALERT_SKEW = dt.timedelta(minutes=5)

INDICATOR_QUERY = """
query($id: String!) {
  indicator(id: $id) {
    id name pattern x_opencti_score revoked valid_from valid_until
    externalReferences(first: 100) {
      edges { node { id source_name description url external_id } }
    }
  }
}
"""
EXTERNAL_REFERENCES_QUERY = """
query($after: ID) {
  externalReferences(first: 500, after: $after) {
    edges { node { id source_name description url external_id } }
    pageInfo { hasNextPage endCursor }
  }
}
"""
EXTERNAL_REFERENCE_ADD = """
mutation($input: ExternalReferenceAddInput!) {
  externalReferenceAdd(input: $input) {
    id source_name description url external_id
  }
}
"""
EXTERNAL_REFERENCE_LINK = """
mutation($id: ID!, $input: StixRefRelationshipAddInput!) {
  stixDomainObjectEdit(id: $id) {
    relationAdd(input: $input) { id fromId toId relationship_type }
  }
}
"""
IDENTITIES_QUERY = """
query($search: String) {
  identities(first: 100, search: $search) {
    edges { node { id name entity_type description } }
  }
}
"""
IDENTITY_ADD = """
mutation($input: IdentityAddInput!) {
  identityAdd(input: $input) { id name entity_type description }
}
"""
SIGHTINGS_QUERY = """
query($fromId: StixRef, $toId: StixRef) {
  stixSightingRelationships(first: 100, fromId: $fromId, toId: $toId) {
    edges { node {
      id fromId toId description first_seen last_seen attribute_count
      x_opencti_negative
      externalReferences(first: 20) {
        edges { node { id source_name url external_id } }
      }
    } }
  }
}
"""
SIGHTING_ADD = """
mutation($input: StixSightingRelationshipAddInput!) {
  stixSightingRelationshipAdd(input: $input) {
    id fromId toId description first_seen last_seen attribute_count
    x_opencti_negative
    externalReferences(first: 20) {
      edges { node { id source_name url external_id } }
    }
  }
}
"""


class InvestigationError(RuntimeError):
    """Invalid evidence or an OpenCTI state that is unsafe to change."""


class ActionError(InvestigationError):
    def __init__(self, action, message):
        super().__init__(message)
        self.action = action


def parse_time(value, field):
    if not isinstance(value, str) or not value:
        raise InvestigationError(f"{field} must be a non-empty ISO timestamp")
    try:
        parsed = dt.datetime.fromisoformat(value.replace("Z", "+00:00"))
    except ValueError as error:
        raise InvestigationError(f"{field} is not an ISO timestamp") from error
    if parsed.utcoffset() is None:
        raise InvestigationError(f"{field} must include a timezone")
    return parsed.astimezone(dt.timezone.utc)


def canonical_time(value, field):
    return parse_time(value, field).isoformat(timespec="microseconds").replace("+00:00", "Z")


def opencti_time(value, field):
    """OpenCTI 7 stores sighting timestamps with millisecond precision."""
    return parse_time(value, field).isoformat(timespec="milliseconds").replace("+00:00", "Z")


def required(mapping, key, kind=str):
    if not isinstance(mapping, dict) or key not in mapping:
        raise InvestigationError(f"missing required field: {key}")
    value = mapping[key]
    if kind is int:
        valid = isinstance(value, int) and not isinstance(value, bool)
    else:
        valid = isinstance(value, kind)
    if not valid or (kind is str and not value.strip()):
        raise InvestigationError(f"invalid field: {key}")
    return value.strip() if kind is str else value


def expected_pattern(indicator):
    value = required(indicator, "value")
    indicator_type = required(indicator, "type").lower()
    if indicator_type == "domain":
        if value != value.lower() or not DOMAIN_RE.fullmatch(value):
            raise InvestigationError("indicator.value must be a normalized domain")
        stix_type = "domain-name"
    elif indicator_type == "ip":
        try:
            address = ipaddress.ip_address(value)
        except ValueError as error:
            raise InvestigationError("indicator.value must be a valid IP address") from error
        if str(address) != value:
            raise InvestigationError("indicator.value must be a normalized IP address")
        stix_type = "ipv6-addr" if address.version == 6 else "ipv4-addr"
    else:
        raise InvestigationError("supported indicator types: domain, ip")
    escaped = value.replace("\\", "\\\\").replace("'", "\\'")
    return f"[{stix_type}:value = '{escaped}']"


def validate_url(url, expected_path, field):
    parsed = urllib.parse.urlparse(url)
    if parsed.scheme != "https" or not parsed.netloc:
        raise InvestigationError(f"{field} must be an absolute HTTPS URL")
    if parsed.username or parsed.password:
        raise InvestigationError(f"{field} must not contain credentials")
    if parsed.path != expected_path:
        raise InvestigationError(f"{field} does not match its evidence ID")


def load_manifest(path):
    document = json.loads(Path(path).read_text(encoding="utf-8"))
    if required(document, "schema_version", int) != 1:
        raise InvestigationError("schema_version must be 1")
    indicator = required(document, "indicator", dict)
    required(indicator, "id")
    pattern = expected_pattern(indicator)
    if required(indicator, "pattern") != pattern:
        raise InvestigationError("indicator.pattern does not match type/value")

    trafficlens = required(document, "trafficlens", dict)
    job_id = required(trafficlens, "job_id")
    if not re.fullmatch(r"\d{8}-\d{6}-[0-9a-f]{4}", job_id):
        raise InvestigationError("trafficlens.job_id has an unexpected format")
    validate_url(
        required(trafficlens, "report_url"), f"/jobs/{job_id}", "trafficlens.report_url"
    )
    observed_at = canonical_time(required(trafficlens, "observed_at"), "trafficlens.observed_at")

    iris = required(document, "iris", dict)
    alert_id = required(iris, "alert_id", int)
    if alert_id <= 0:
        raise InvestigationError("iris.alert_id must be positive")
    validate_url(required(iris, "alert_url"), f"/alerts/{alert_id}", "iris.alert_url")
    alert_time = parse_time(required(iris, "event_time"), "iris.event_time")
    skew = abs(alert_time - parse_time(observed_at, "trafficlens.observed_at"))
    if skew > MAX_ALERT_SKEW:
        raise InvestigationError("IRIS event_time differs from TrafficLens by more than 5 minutes")

    system = required(document, "observed_system", dict)
    required(system, "name")
    required(system, "description")

    normalized = copy.deepcopy(document)
    normalized["trafficlens"]["observed_at"] = observed_at
    normalized["iris"]["event_time"] = canonical_time(iris["event_time"], "iris.event_time")
    normalized["sighting_description"] = (
        f"TrafficLens job {job_id}; IRIS alert {alert_id}. "
        "Observed in the supplied traffic report; no threat actor attribution."
    )
    return normalized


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
                "User-Agent": "opencti-investigation-linker/1.0",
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
        return payload.get("data") or {}


def connection_nodes(connection):
    return [edge["node"] for edge in (connection or {}).get("edges", [])]


class InvestigationLinker:
    def __init__(self, api, manifest):
        self.api = api
        self.manifest = manifest
        self.action = "validate"

    def _indicator(self):
        node = self.api.graphql(
            INDICATOR_QUERY, {"id": self.manifest["indicator"]["id"]}
        ).get("indicator")
        if not node:
            raise InvestigationError("indicator was not found")
        if node.get("pattern") != self.manifest["indicator"]["pattern"]:
            raise InvestigationError("OpenCTI indicator pattern differs from the manifest")
        return node

    def _all_external_references(self):
        nodes = []
        after = None
        while True:
            page = self.api.graphql(EXTERNAL_REFERENCES_QUERY, {"after": after})[
                "externalReferences"
            ]
            nodes.extend(connection_nodes(page))
            info = page.get("pageInfo") or {}
            if not info.get("hasNextPage"):
                return nodes
            after = info.get("endCursor")
            if not after:
                raise InvestigationError("external reference pagination returned no endCursor")

    def _reference_specs(self):
        trafficlens = self.manifest["trafficlens"]
        iris = self.manifest["iris"]
        indicator = self.manifest["indicator"]
        return [
            {
                "source_name": "TrafficLens",
                "external_id": f"trafficlens-job:{trafficlens['job_id']}",
                "url": trafficlens["report_url"],
                "description": (
                    f"TrafficLens report {trafficlens['job_id']}; "
                    f"{indicator['type']} {indicator['value']}; "
                    f"observed {trafficlens['observed_at']}."
                ),
            },
            {
                "source_name": "IRIS",
                "external_id": f"iris-alert:{iris['alert_id']}",
                "url": iris["alert_url"],
                "description": (
                    f"IRIS alert {iris['alert_id']} for {indicator['value']}; "
                    f"event {iris['event_time']}; TrafficLens job {trafficlens['job_id']}."
                ),
            },
        ]

    def _observed_system(self):
        expected = self.manifest["observed_system"]
        nodes = connection_nodes(
            self.api.graphql(IDENTITIES_QUERY, {"search": expected["name"]})["identities"]
        )
        exact = [node for node in nodes if node.get("name") == expected["name"]]
        if len(exact) > 1:
            raise InvestigationError("multiple observed System identities have the same name")
        if exact and exact[0].get("entity_type") != "System":
            raise InvestigationError("observed_system name belongs to a non-System identity")
        return exact[0] if exact else None

    def _sightings(self, system_id):
        page = self.api.graphql(
            SIGHTINGS_QUERY,
            {"fromId": self.manifest["indicator"]["id"], "toId": system_id},
        )["stixSightingRelationships"]
        return connection_nodes(page)

    def _sighting_contains_evidence(self, node):
        """OpenCTI merges repeated sightings of one indicator/System pair."""
        expected = self.manifest
        expected_references = {
            f"trafficlens-job:{expected['trafficlens']['job_id']}",
            f"iris-alert:{expected['iris']['alert_id']}",
        }
        actual_references = {
            ref.get("external_id")
            for ref in connection_nodes(node.get("externalReferences"))
        }
        if not expected_references.issubset(actual_references):
            return False
        observed = opencti_time(
            expected["trafficlens"]["observed_at"], "trafficlens.observed_at"
        )
        first_seen = opencti_time(node.get("first_seen"), "sighting.first_seen")
        last_seen = opencti_time(node.get("last_seen"), "sighting.last_seen")
        count = node.get("attribute_count")
        return (
            first_seen <= observed <= last_seen
            and isinstance(count, int)
            and not isinstance(count, bool)
            and count >= 1
            and node.get("x_opencti_negative") is False
        )

    def _matching_sighting(self, sightings):
        expected = self.manifest
        matches = []
        for node in sightings:
            if self._sighting_contains_evidence(node):
                matches.append(node)
                continue
            same_time = (
                opencti_time(node.get("first_seen"), "sighting.first_seen")
                == opencti_time(expected["trafficlens"]["observed_at"], "trafficlens.observed_at")
                and opencti_time(node.get("last_seen"), "sighting.last_seen")
                == opencti_time(expected["trafficlens"]["observed_at"], "trafficlens.observed_at")
                and node.get("attribute_count") == 1
                and node.get("x_opencti_negative") is False
            )
            if same_time and node.get("description") == expected["sighting_description"]:
                matches.append(node)
            elif same_time:
                raise InvestigationError("a different sighting already uses this evidence time")
        if len(matches) > 1:
            raise InvestigationError("duplicate matching sightings already exist")
        return matches[0] if matches else None

    def _call(self, action, query, variables):
        self.action = action
        return self.api.graphql(query, variables)

    def _verify(self, reference_ids, system_id, sighting_id):
        indicator = self._indicator()
        linked = {
            node["id"]: node for node in connection_nodes(indicator.get("externalReferences"))
        }
        missing_links = sorted(set(reference_ids) - set(linked))
        sightings = self._sightings(system_id)
        matching = [node for node in sightings if node.get("id") == sighting_id]
        if missing_links or len(matching) != 1:
            raise InvestigationError("post-apply verification failed: links or sighting missing")
        sighting = matching[0]
        evidence_ids = {
            node["id"] for node in connection_nodes(sighting.get("externalReferences"))
        }
        expected = self.manifest
        valid = (
            sighting.get("fromId") == expected["indicator"]["id"]
            and sighting.get("toId") == system_id
            and self._sighting_contains_evidence(sighting)
            and set(reference_ids).issubset(evidence_ids)
        )
        if not valid:
            raise InvestigationError("post-apply verification failed: sighting evidence differs")
        protected = {
            key: indicator.get(key)
            for key in ("x_opencti_score", "revoked", "valid_from", "valid_until")
        }
        return {
            "indicator_external_references": sorted(set(reference_ids) & set(linked)),
            "sighting_external_references": sorted(set(reference_ids) & evidence_ids),
            "sighting_id": sighting_id,
            "observed_system_id": system_id,
            "protected_indicator_fields": protected,
            "passed": True,
        }

    def run(self, apply=False):
        report = {
            "mode": "apply" if apply else "dry-run",
            "indicator_id": self.manifest["indicator"]["id"],
            "trafficlens_job_id": self.manifest["trafficlens"]["job_id"],
            "iris_alert_id": self.manifest["iris"]["alert_id"],
            "observed_at": self.manifest["trafficlens"]["observed_at"],
            "planned": {
                "create_external_references": [],
                "link_external_references": [],
                "create_observed_system": False,
                "create_sighting": False,
            },
            "external_references": [],
            "observed_system": None,
            "sighting": None,
            "verification": {"checked": False},
            "failed": None,
        }
        try:
            self.action = "read-indicator"
            indicator = self._indicator()
            report["indicator_before"] = {
                key: indicator.get(key)
                for key in (
                    "id", "pattern", "x_opencti_score", "revoked", "valid_from", "valid_until"
                )
            }
            linked_nodes = connection_nodes(indicator.get("externalReferences"))
            linked_ids = {node["id"] for node in linked_nodes}
            self.action = "read-external-references"
            global_nodes = self._all_external_references()
            reference_states = []
            for spec in self._reference_specs():
                candidates = [
                    node for node in global_nodes
                    if node.get("source_name") == spec["source_name"]
                    and node.get("external_id") == spec["external_id"]
                ]
                if len(candidates) > 1:
                    raise InvestigationError(
                        f"duplicate external reference identity: {spec['external_id']}"
                    )
                node = candidates[0] if candidates else None
                if node and node.get("url") != spec["url"]:
                    raise InvestigationError(
                        f"external reference URL differs: {spec['external_id']}"
                    )
                if node is None:
                    attached = [
                        item for item in linked_nodes
                        if item.get("source_name") == spec["source_name"]
                        and item.get("url") == spec["url"]
                    ]
                    if len(attached) > 1:
                        raise InvestigationError(f"duplicate attached URL: {spec['url']}")
                    node = attached[0] if attached else None
                state = {
                    **spec,
                    "id": node.get("id") if node else None,
                    "created": False,
                    "linked": bool(node and node["id"] in linked_ids),
                }
                if node is None:
                    report["planned"]["create_external_references"].append(spec["external_id"])
                if not state["linked"]:
                    report["planned"]["link_external_references"].append(spec["external_id"])
                reference_states.append(state)

            self.action = "read-observed-system"
            system = self._observed_system()
            report["planned"]["create_observed_system"] = system is None
            sighting = None
            existing_sighting_ids = set()
            if system:
                self.action = "read-sightings"
                existing_sightings = self._sightings(system["id"])
                existing_sighting_ids = {node["id"] for node in existing_sightings}
                sighting = self._matching_sighting(existing_sightings)
            report["planned"]["create_sighting"] = sighting is None
            report["external_references"] = reference_states
            report["observed_system"] = {
                "id": system.get("id") if system else None,
                "name": self.manifest["observed_system"]["name"],
                "created": False,
            }
            report["sighting"] = {
                "id": sighting.get("id") if sighting else None,
                "created": False,
                "merged_into_existing": False,
            }

            if apply:
                for state in reference_states:
                    if state["id"] is None:
                        created = self._call(
                            f"create-external-reference:{state['external_id']}",
                            EXTERNAL_REFERENCE_ADD,
                            {"input": {key: state[key] for key in (
                                "source_name", "external_id", "url", "description"
                            )}},
                        )["externalReferenceAdd"]
                        state.update(id=created["id"], created=True)
                    if not state["linked"]:
                        self._call(
                            f"link-external-reference:{state['external_id']}",
                            EXTERNAL_REFERENCE_LINK,
                            {
                                "id": self.manifest["indicator"]["id"],
                                "input": {
                                    "toId": state["id"],
                                    "relationship_type": "external-reference",
                                },
                            },
                        )
                        state["linked"] = True

                if system is None:
                    system = self._call(
                        "create-observed-system",
                        IDENTITY_ADD,
                        {"input": {
                            "type": "System",
                            "name": self.manifest["observed_system"]["name"],
                            "description": self.manifest["observed_system"]["description"],
                        }},
                    )["identityAdd"]
                    report["observed_system"]["created"] = True
                report["observed_system"]["id"] = system["id"]

                if sighting is None:
                    sighting = self._call(
                        "create-sighting",
                        SIGHTING_ADD,
                        {"input": {
                            "fromId": self.manifest["indicator"]["id"],
                            "toId": system["id"],
                            "description": self.manifest["sighting_description"],
                            "first_seen": self.manifest["trafficlens"]["observed_at"],
                            "last_seen": self.manifest["trafficlens"]["observed_at"],
                            "attribute_count": 1,
                            "x_opencti_negative": False,
                            "externalReferences": [state["id"] for state in reference_states],
                        }},
                    )["stixSightingRelationshipAdd"]
                    report["sighting"]["created"] = sighting["id"] not in existing_sighting_ids
                    report["sighting"]["merged_into_existing"] = (
                        sighting["id"] in existing_sighting_ids
                    )
                report["sighting"]["id"] = sighting["id"]
                self.action = "verify"
                report["verification"] = {
                    "checked": True,
                    **self._verify(
                        [state["id"] for state in reference_states], system["id"], sighting["id"]
                    ),
                }
        except Exception as error:
            report["failed"] = {
                "action": getattr(error, "action", self.action),
                "error": str(error),
            }
        return report


def write_report(path, report):
    if not path:
        return
    destination = Path(path).expanduser()
    destination.parent.mkdir(parents=True, exist_ok=True)
    temporary = destination.with_suffix(destination.suffix + ".tmp")
    temporary.write_text(json.dumps(report, ensure_ascii=False, indent=2) + "\n", encoding="utf-8")
    os.chmod(temporary, 0o600)
    temporary.replace(destination)


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--manifest", required=True, help="Verified investigation JSON manifest")
    parser.add_argument("--apply", action="store_true", help="Apply changes; default is dry-run")
    parser.add_argument("--report", help="Write a mode-0600 JSON report")
    parser.add_argument("--url", default=os.environ.get("OPENCTI_URL", "http://127.0.0.1:8888"))
    args = parser.parse_args(argv)
    token = os.environ.get("OPENCTI_TOKEN")
    if not token:
        parser.error("set OPENCTI_TOKEN to the least-privilege importer token")
    try:
        manifest = load_manifest(args.manifest)
    except (OSError, ValueError, InvestigationError) as error:
        parser.error(str(error))
    report = InvestigationLinker(OpenCTI(args.url, token), manifest).run(apply=args.apply)
    write_report(args.report, report)
    print(json.dumps(report, ensure_ascii=False, indent=2))
    return 1 if report["failed"] else 0


if __name__ == "__main__":
    sys.exit(main())
