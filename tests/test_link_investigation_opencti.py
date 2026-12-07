import copy
import importlib.util
import json
import tempfile
import unittest
from pathlib import Path

MODULE_PATH = Path(__file__).parents[1] / "deploy" / "link_investigation_opencti.py"
SPEC = importlib.util.spec_from_file_location("link_investigation_opencti", MODULE_PATH)
MODULE = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(MODULE)


VALID = {
    "schema_version": 1,
    "indicator": {
        "id": "indicator-1",
        "type": "domain",
        "value": "evil-c2.example",
        "pattern": "[domain-name:value = 'evil-c2.example']",
    },
    "trafficlens": {
        "job_id": "20261123-101302-f172",
        "report_url": "https://trafficlens.apps.monitoring.test/jobs/20261123-101302-f172#ioc",
        "observed_at": "2026-11-23T05:14:13.448066Z",
    },
    "iris": {
        "alert_id": 1330,
        "alert_url": "https://iris.apps.monitoring.test/alerts/1330",
        "event_time": "2026-11-23T05:14:13.500000Z",
    },
    "observed_system": {
        "name": "redos-server.monitoring.test",
        "description": "Lab traffic-analysis host; the supplied PCAP is demonstrative.",
    },
}


def ref_connection(nodes):
    return {"edges": [{"node": copy.deepcopy(node)} for node in nodes]}


class FakeGraphQL:
    def __init__(self):
        self.indicator = {
            "id": "indicator-1",
            "name": "BlockBoard DOMAIN evil-c2.example",
            "pattern": VALID["indicator"]["pattern"],
            "x_opencti_score": 50,
            "revoked": False,
            "valid_from": "2026-11-30T15:17:02.352Z",
            "valid_until": "2026-12-07T15:17:02.352Z",
        }
        self.links = []
        self.references = []
        self.identities = []
        self.sightings = []
        self.mutation_count = 0
        self.fail_before = None
        self.fail_after = None
        self.aggregate_sightings = False

    def _indicator_node(self):
        return {
            **copy.deepcopy(self.indicator),
            "externalReferences": ref_connection(
                [self.references[index] for index in self.links]
            ),
        }

    def graphql(self, query, variables=None):
        variables = variables or {}
        if query in (
            MODULE.EXTERNAL_REFERENCE_ADD,
            MODULE.EXTERNAL_REFERENCE_LINK,
            MODULE.IDENTITY_ADD,
            MODULE.SIGHTING_ADD,
        ):
            self.mutation_count += 1
        if self.fail_before == query:
            raise RuntimeError("injected failure before mutation")
        result = self._graphql(query, variables)
        if self.fail_after == query:
            raise RuntimeError("injected failure after mutation")
        return result

    def _graphql(self, query, variables):
        if query == MODULE.INDICATOR_QUERY:
            return {"indicator": self._indicator_node()}
        if query == MODULE.EXTERNAL_REFERENCES_QUERY:
            return {"externalReferences": {
                **ref_connection(self.references),
                "pageInfo": {"hasNextPage": False, "endCursor": None},
            }}
        if query == MODULE.EXTERNAL_REFERENCE_ADD:
            node = {
                "id": f"ref-{len(self.references) + 1}",
                **copy.deepcopy(variables["input"]),
            }
            self.references.append(node)
            return {"externalReferenceAdd": copy.deepcopy(node)}
        if query == MODULE.EXTERNAL_REFERENCE_LINK:
            ref_id = variables["input"]["toId"]
            index = next(i for i, node in enumerate(self.references) if node["id"] == ref_id)
            if index not in self.links:
                self.links.append(index)
            return {"stixDomainObjectEdit": {"relationAdd": {
                "id": f"link-{ref_id}", "fromId": variables["id"], "toId": ref_id,
                "relationship_type": "external-reference",
            }}}
        if query == MODULE.IDENTITIES_QUERY:
            nodes = [n for n in self.identities if variables["search"] in n["name"]]
            return {"identities": ref_connection(nodes)}
        if query == MODULE.IDENTITY_ADD:
            node = {
                "id": f"system-{len(self.identities) + 1}",
                "entity_type": variables["input"]["type"],
                "name": variables["input"]["name"],
                "description": variables["input"]["description"],
            }
            self.identities.append(node)
            return {"identityAdd": copy.deepcopy(node)}
        if query == MODULE.SIGHTINGS_QUERY:
            nodes = [
                node for node in self.sightings
                if node["fromId"] == variables["fromId"]
                and node["toId"] == variables["toId"]
            ]
            return {"stixSightingRelationships": ref_connection(nodes)}
        if query == MODULE.SIGHTING_ADD:
            data = copy.deepcopy(variables["input"])
            reference_ids = data.pop("externalReferences")
            refs = [node for node in self.references if node["id"] in reference_ids]
            if self.aggregate_sightings:
                existing = next((node for node in self.sightings if (
                    node["fromId"] == data["fromId"] and node["toId"] == data["toId"]
                )), None)
                if existing:
                    first_seen = min(existing["first_seen"], data["first_seen"])
                    last_seen = max(existing["last_seen"], data["last_seen"])
                    count = existing["attribute_count"] + 1
                    combined_refs = {
                        node["id"]: node
                        for node in MODULE.connection_nodes(existing["externalReferences"])
                    }
                    combined_refs.update({node["id"]: node for node in refs})
                    existing.update(data)
                    existing.update(
                        first_seen=first_seen,
                        last_seen=last_seen,
                        attribute_count=count,
                        externalReferences=ref_connection(combined_refs.values()),
                    )
                    return {"stixSightingRelationshipAdd": copy.deepcopy(existing)}
            node = {
                "id": f"sighting-{len(self.sightings) + 1}",
                **data,
                "externalReferences": ref_connection(refs),
            }
            self.sightings.append(node)
            return {"stixSightingRelationshipAdd": copy.deepcopy(node)}
        raise AssertionError("unexpected GraphQL query")


class InvestigationLinkerTest(unittest.TestCase):
    def setUp(self):
        self.tempdir = tempfile.TemporaryDirectory()
        self.manifest_path = Path(self.tempdir.name) / "manifest.json"
        self.write_manifest(VALID)
        self.api = FakeGraphQL()

    def tearDown(self):
        self.tempdir.cleanup()

    def write_manifest(self, document):
        self.manifest_path.write_text(json.dumps(document), encoding="utf-8")

    def manifest(self, document=None):
        self.write_manifest(document or VALID)
        return MODULE.load_manifest(self.manifest_path)

    def linker(self):
        return MODULE.InvestigationLinker(self.api, self.manifest())

    def test_dry_run_validates_without_mutations(self):
        report = self.linker().run()
        self.assertIsNone(report["failed"])
        self.assertEqual(report["mode"], "dry-run")
        self.assertEqual(len(report["planned"]["create_external_references"]), 2)
        self.assertEqual(len(report["planned"]["link_external_references"]), 2)
        self.assertTrue(report["planned"]["create_observed_system"])
        self.assertTrue(report["planned"]["create_sighting"])
        self.assertEqual(self.api.mutation_count, 0)
        self.assertFalse(report["verification"]["checked"])

    def test_apply_creates_complete_evidence_chain(self):
        before = copy.deepcopy(self.api.indicator)
        report = self.linker().run(apply=True)
        self.assertIsNone(report["failed"])
        self.assertEqual(len(self.api.references), 2)
        self.assertEqual(len(self.api.links), 2)
        self.assertEqual(len(self.api.identities), 1)
        self.assertEqual(self.api.identities[0]["entity_type"], "System")
        self.assertEqual(len(self.api.sightings), 1)
        sighting = self.api.sightings[0]
        self.assertEqual(sighting["first_seen"], VALID["trafficlens"]["observed_at"])
        self.assertEqual(sighting["last_seen"], VALID["trafficlens"]["observed_at"])
        self.assertEqual(sighting["attribute_count"], 1)
        self.assertFalse(sighting["x_opencti_negative"])
        self.assertTrue(report["verification"]["passed"])
        self.assertEqual(report["verification"]["protected_indicator_fields"], {
            key: before[key]
            for key in ("x_opencti_score", "revoked", "valid_from", "valid_until")
        })

    def test_opencti_millisecond_precision_is_idempotent(self):
        first = self.linker().run(apply=True)
        self.assertIsNone(first["failed"])
        self.api.sightings[0]["first_seen"] = "2026-11-23T05:14:13.448Z"
        self.api.sightings[0]["last_seen"] = "2026-11-23T05:14:13.448Z"
        second = self.linker().run(apply=True)
        self.assertIsNone(second["failed"])
        self.assertFalse(second["planned"]["create_sighting"])
        self.assertEqual(len(self.api.sightings), 1)
        self.assertTrue(second["verification"]["passed"])

    def test_repeated_apply_is_idempotent(self):
        first = self.linker().run(apply=True)
        second = self.linker().run(apply=True)
        self.assertIsNone(second["failed"])
        self.assertEqual(second["planned"], {
            "create_external_references": [],
            "link_external_references": [],
            "create_observed_system": False,
            "create_sighting": False,
        })
        self.assertEqual(second["sighting"]["id"], first["sighting"]["id"])
        self.assertEqual(len(self.api.references), 2)
        self.assertEqual(len(self.api.identities), 1)
        self.assertEqual(len(self.api.sightings), 1)
        self.assertEqual(self.api.mutation_count, 6)

    def test_opencti_aggregates_independent_observation_idempotently(self):
        self.api.aggregate_sightings = True
        first = self.linker().run(apply=True)
        self.assertIsNone(first["failed"])
        second_document = copy.deepcopy(VALID)
        second_document["trafficlens"].update(
            job_id="20261116-101302-91ba",
            report_url=(
                "https://trafficlens.apps.monitoring.test/"
                "jobs/20261116-101302-91ba#ioc"
            ),
            observed_at="2026-11-16T05:14:10.674332Z",
        )
        second_document["iris"].update(
            alert_id=1093,
            alert_url="https://iris.apps.monitoring.test/alerts/1093",
            event_time="2026-11-16T05:14:10.727000Z",
        )
        second = MODULE.InvestigationLinker(
            self.api, self.manifest(second_document)
        ).run(apply=True)
        self.assertIsNone(second["failed"])
        self.assertFalse(second["sighting"]["created"])
        self.assertTrue(second["sighting"]["merged_into_existing"])
        self.assertEqual(second["sighting"]["id"], first["sighting"]["id"])
        self.assertEqual(len(self.api.sightings), 1)
        sighting = self.api.sightings[0]
        self.assertEqual(sighting["first_seen"], "2026-11-16T05:14:10.674332Z")
        self.assertEqual(sighting["last_seen"], VALID["trafficlens"]["observed_at"])
        self.assertEqual(sighting["attribute_count"], 2)
        self.assertEqual(len(self.api.references), 4)
        self.assertEqual(len(MODULE.connection_nodes(sighting["externalReferences"])), 4)
        self.assertTrue(second["verification"]["passed"])
        mutation_count = self.api.mutation_count
        repeated = MODULE.InvestigationLinker(
            self.api, self.manifest(second_document)
        ).run(apply=True)
        self.assertIsNone(repeated["failed"])
        self.assertFalse(repeated["planned"]["create_sighting"])
        self.assertEqual(self.api.mutation_count, mutation_count)
        self.assertEqual(self.api.sightings[0]["attribute_count"], 2)
        self.assertTrue(repeated["verification"]["passed"])

    def test_recovers_orphan_reference_without_duplicate(self):
        self.api.fail_before = MODULE.EXTERNAL_REFERENCE_LINK
        failed = self.linker().run(apply=True)
        self.assertEqual(failed["failed"]["action"], "link-external-reference:trafficlens-job:20261123-101302-f172")
        self.assertEqual(len(self.api.references), 1)
        self.api.fail_before = None
        recovered = self.linker().run(apply=True)
        self.assertIsNone(recovered["failed"])
        self.assertEqual(len(self.api.references), 2)
        self.assertEqual(len({node["external_id"] for node in self.api.references}), 2)
        self.assertTrue(recovered["verification"]["passed"])

    def test_recovers_after_sighting_response_failure(self):
        self.api.fail_after = MODULE.SIGHTING_ADD
        failed = self.linker().run(apply=True)
        self.assertEqual(failed["failed"]["action"], "create-sighting")
        self.assertEqual(len(self.api.sightings), 1)
        self.api.fail_after = None
        recovered = self.linker().run(apply=True)
        self.assertIsNone(recovered["failed"])
        self.assertFalse(recovered["sighting"]["created"])
        self.assertEqual(len(self.api.sightings), 1)
        self.assertTrue(recovered["verification"]["passed"])

    def test_existing_unlinked_references_are_reused(self):
        linker = self.linker()
        for spec in linker._reference_specs():
            node = {"id": f"existing-{len(self.api.references) + 1}", **spec}
            self.api.references.append(node)
        report = linker.run(apply=True)
        self.assertIsNone(report["failed"])
        self.assertEqual(len(self.api.references), 2)
        self.assertEqual(report["planned"]["create_external_references"], [])
        self.assertEqual(len(report["planned"]["link_external_references"]), 2)

    def test_rejects_mismatched_trafficlens_url(self):
        document = copy.deepcopy(VALID)
        document["trafficlens"]["report_url"] = (
            "https://trafficlens.apps.monitoring.test/jobs/20261123-101302-aaaa#ioc"
        )
        with self.assertRaisesRegex(MODULE.InvestigationError, "does not match"):
            self.manifest(document)

    def test_rejects_unrelated_iris_time(self):
        document = copy.deepcopy(VALID)
        document["iris"]["event_time"] = "2026-11-23T06:14:13.500000Z"
        with self.assertRaisesRegex(MODULE.InvestigationError, "more than 5 minutes"):
            self.manifest(document)

    def test_rejects_pattern_mismatch_before_api(self):
        document = copy.deepcopy(VALID)
        document["indicator"]["pattern"] = "[domain-name:value = 'other.example']"
        with self.assertRaisesRegex(MODULE.InvestigationError, "does not match"):
            self.manifest(document)
        self.assertEqual(self.api.mutation_count, 0)

    def test_rejects_non_system_observed_identity(self):
        self.api.identities.append({
            "id": "org-1", "name": VALID["observed_system"]["name"],
            "entity_type": "Organization", "description": "wrong type",
        })
        report = self.linker().run(apply=True)
        self.assertIn("non-System", report["failed"]["error"])
        self.assertEqual(self.api.mutation_count, 0)

    def test_rejects_conflicting_sighting(self):
        self.api.identities.append({
            "id": "system-1", "name": VALID["observed_system"]["name"],
            "entity_type": "System", "description": "existing",
        })
        self.api.sightings.append({
            "id": "other-sighting", "fromId": "indicator-1", "toId": "system-1",
            "description": "unrelated", "first_seen": VALID["trafficlens"]["observed_at"],
            "last_seen": VALID["trafficlens"]["observed_at"], "attribute_count": 1,
            "x_opencti_negative": False, "externalReferences": ref_connection([]),
        })
        report = self.linker().run(apply=True)
        self.assertIn("different sighting", report["failed"]["error"])
        self.assertEqual(len(self.api.sightings), 1)

    def test_rejects_credentials_in_evidence_url(self):
        document = copy.deepcopy(VALID)
        document["iris"]["alert_url"] = "https://user:secret@iris.apps.monitoring.test/alerts/1330"
        with self.assertRaisesRegex(MODULE.InvestigationError, "must not contain credentials"):
            self.manifest(document)


if __name__ == "__main__":
    unittest.main()
