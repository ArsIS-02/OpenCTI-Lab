import copy
import fcntl
import importlib.util
import json
import os
import sqlite3
import tempfile
import unittest
from pathlib import Path

MODULE_PATH = Path(__file__).parents[1] / "deploy" / "sync_blockboard_opencti.py"
SPEC = importlib.util.spec_from_file_location("sync_blockboard_opencti", MODULE_PATH)
MODULE = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(MODULE)

NOW = 1_800_000_000.0


def managed_node(entry, **overrides):
    node = {
        "id": "indicator-" + str(entry["id"]),
        "name": f"BlockBoard {entry['itype'].upper()} {entry['value']}",
        "description": MODULE.build_description(entry),
        "pattern": entry["pattern"],
        "x_opencti_score": 50,
        **MODULE.expected_validity(entry),
        "revoked": False,
    }
    node.update(overrides)
    return node


def apply_changes(node, changes):
    result = copy.deepcopy(node)
    for change in changes:
        key = change["key"]
        values = change["value"]
        value = values[0] if values else None
        if key == "revoked" and value is not None:
            value = value == "true"
        elif key == "x_opencti_score" and value is not None:
            value = int(value)
        result[key] = value
    return result


class SyncBlockBoardTest(unittest.TestCase):
    def setUp(self):
        self.tempdir = tempfile.TemporaryDirectory()
        self.db_path = Path(self.tempdir.name) / "blockboard.db"
        self.report_path = Path(self.tempdir.name) / "report.json"
        self.state_path = Path(self.tempdir.name) / "state.json"
        self.lock_path = Path(self.tempdir.name) / "sync.lock"
        connection = sqlite3.connect(self.db_path)
        connection.execute(
            "CREATE TABLE blocks("
            "id INTEGER PRIMARY KEY, indicator TEXT, itype TEXT, reason TEXT, "
            "source TEXT, created REAL, expires REAL, active INTEGER, "
            "status TEXT, executor_msg TEXT)"
        )
        rows = [
            (1, "203.0.113.10", "ip", "C2", "feedpipe:test", NOW - 100, NOW + 1000, 1, "ok", "saved"),
            (2, "Example.COM.", "domain", "Phishing", "feedpipe:test", NOW - 90, NOW + 900, 1, "ok", "saved"),
            (3, "198.51.100.20", "ip", "Expired", "feedpipe:test", NOW - 2000, NOW - 1, 1, "ok", "saved"),
            (4, "not-an-ip", "ip", "Bad", "feedpipe:test", NOW - 80, NOW + 800, 1, "ok", "saved"),
            (5, "192.0.2.50", "ip", "Inactive", "feedpipe:test", NOW - 70, NOW + 700, 0, "ok", "saved"),
            (6, "203.0.113.10", "ip", "Older duplicate", "feedpipe:test", NOW - 200, NOW + 500, 1, "ok", "saved"),
            (7, "2001:db8::1", "ip", "IPv6", "feedpipe:test", NOW - 60, None, 1, "ok", "saved"),
        ]
        connection.executemany("INSERT INTO blocks VALUES (?,?,?,?,?,?,?,?,?,?)", rows)
        connection.commit()
        connection.close()

    def tearDown(self):
        self.tempdir.cleanup()

    def active(self):
        active, _, _ = MODULE.load_snapshot(self.db_path, NOW)
        return active

    def entry(self, value):
        return next(entry for entry in self.active().values() if entry["value"] == value)

    def main_args(self, *extra):
        return [
            "--db", str(self.db_path), "--token", "test",
            "--report", str(self.report_path), "--state", str(self.state_path),
            "--lock", str(self.lock_path), *extra,
        ]

    def run_main(self, api_class, *extra):
        original = MODULE.OpenCTI
        original_time = MODULE.time.time
        MODULE.OpenCTI = api_class
        MODULE.time.time = lambda: NOW
        try:
            return MODULE.main(self.main_args(*extra))
        finally:
            MODULE.OpenCTI = original
            MODULE.time.time = original_time

    def test_load_normalizes_filters_and_deduplicates(self):
        entries, stats = MODULE.load_blocks(self.db_path, NOW)
        by_value = {entry["value"]: entry for entry in entries}
        self.assertEqual(stats["active_rows"], 6)
        self.assertEqual(stats["inactive_rows"], 1)
        self.assertEqual(stats["unique_iocs"], 3)
        self.assertEqual(stats["expired"], 1)
        self.assertEqual(stats["invalid"], 1)
        self.assertEqual(stats["duplicate_rows"], 1)
        self.assertEqual(by_value["203.0.113.10"]["id"], 1)
        self.assertEqual(by_value["example.com"]["pattern"], "[domain-name:value = 'example.com']")
        self.assertEqual(by_value["2001:db8::1"]["pattern"], "[ipv6-addr:value = '2001:db8::1']")
        self.assertIsNone(by_value["2001:db8::1"]["expires"])

    def test_snapshot_tracks_inactive_and_expired_for_revocation(self):
        active, inactive, stats = MODULE.load_snapshot(self.db_path, NOW)
        self.assertEqual(len(active), 3)
        self.assertEqual(len(inactive), 2)
        self.assertIn("[ipv4-addr:value = '192.0.2.50']", inactive)
        self.assertIn("[ipv4-addr:value = '198.51.100.20']", inactive)
        self.assertEqual(stats["inactive_unique_iocs"], 2)

    def test_create_preserves_source_reason_and_validity(self):
        entry = self.entry("example.com")
        calls = []

        class FakeOpenCTI(MODULE.OpenCTI):
            def __init__(self):
                pass

            def graphql(self, query, variables=None):
                calls.append((query, variables))
                return {"indicatorAdd": {"id": "indicator-1", "revoked": False, **variables["input"]}}

        created = FakeOpenCTI().create(entry, 50)
        input_data = calls[0][1]["input"]
        self.assertEqual(created["id"], "indicator-1")
        self.assertEqual(input_data["x_opencti_score"], 50)
        self.assertEqual(input_data["valid_from"], MODULE.iso_utc(NOW - 90))
        self.assertEqual(input_data["valid_until"], MODULE.iso_utc(NOW + 900))
        self.assertIn("feedpipe:test", input_data["description"])
        self.assertIn("Phishing", input_data["description"])
        self.assertIn("BlockBoard active block #2", input_data["description"])

    def test_create_patches_lifecycle_generated_valid_until(self):
        entry = self.entry("example.com")
        calls = []

        class FakeOpenCTI(MODULE.OpenCTI):
            def __init__(self):
                pass

            def graphql(self, query, variables=None):
                calls.append((query, variables))
                if "indicatorAdd" in query:
                    return {"indicatorAdd": {
                        "id": "indicator-1", "pattern": entry["pattern"], "revoked": False,
                        "valid_from": variables["input"]["valid_from"],
                        "valid_until": "2030-01-01T00:00:00.000Z",
                    }}
                return {"indicatorFieldPatch": {
                    "id": "indicator-1", "valid_from": MODULE.iso_utc(NOW - 90),
                    "valid_until": variables["input"][0]["value"][0], "revoked": False,
                }}

        created = FakeOpenCTI().create(entry, 50)
        self.assertEqual(len(calls), 2)
        self.assertEqual(calls[1][1]["input"], [{
            "key": "valid_until", "value": [MODULE.iso_utc(NOW + 900)]
        }])
        self.assertEqual(created["valid_until"], MODULE.iso_utc(NOW + 900))

    def test_permanent_block_clears_decay_generated_expiration(self):
        entry = self.entry("2001:db8::1")
        calls = []

        class FakeOpenCTI(MODULE.OpenCTI):
            def __init__(self):
                pass

            def graphql(self, query, variables=None):
                calls.append((query, variables))
                if "indicatorAdd" in query:
                    assert "valid_until" not in variables["input"]
                    return {"indicatorAdd": {
                        "id": "indicator-7", "revoked": False,
                        "valid_from": variables["input"]["valid_from"],
                        "valid_until": "2030-01-01T00:00:00.000Z",
                    }}
                return {"indicatorFieldPatch": {
                    "id": "indicator-7", "valid_from": MODULE.iso_utc(NOW - 60),
                    "valid_until": None, "revoked": False,
                }}

        created = FakeOpenCTI().create(entry, 50)
        self.assertIsNone(created["valid_until"])
        self.assertEqual(calls[1][1]["input"], [{"key": "valid_until", "value": []}])

    def test_update_repairs_metadata_and_ttl_without_touching_score(self):
        entry = self.entry("example.com")
        node = managed_node(
            entry, description=MODULE.MANAGED_MARKER + "2.\nold metadata",
            valid_until="2030-01-01T00:00:00.000Z", x_opencti_score=37,
        )
        plan = MODULE.build_plan({entry["pattern"]: entry}, {}, [node], 50)
        self.assertEqual(plan["stats"]["update_candidates"], 1)
        action = plan["actions"][0]
        self.assertNotIn("x_opencti_score", [c["key"] for c in action["changes"]])

        class FakeOpenCTI(MODULE.OpenCTI):
            def __init__(self):
                pass

            def patch(self, indicator_id, changes):
                self.changes = changes
                return apply_changes(node, changes)

        result = FakeOpenCTI().apply_action(action, 50)
        self.assertEqual(result["description"], MODULE.build_description(entry))
        self.assertEqual(result["valid_until"], MODULE.iso_utc(NOW + 900))
        self.assertEqual(result["x_opencti_score"], 37)

    def test_permanent_update_clears_existing_expiration(self):
        entry = self.entry("2001:db8::1")
        node = managed_node(entry, valid_until="2030-01-01T00:00:00.000Z")
        plan = MODULE.build_plan({entry["pattern"]: entry}, {}, [node], 50)
        change = next(c for c in plan["actions"][0]["changes"] if c["key"] == "valid_until")
        self.assertEqual(change["value"], [])

    def test_reactivation_sets_false_score_and_validity(self):
        entry = self.entry("example.com")
        node = managed_node(entry, revoked=True, x_opencti_score=0)
        plan = MODULE.build_plan({entry["pattern"]: entry}, {}, [node], 50)
        action = plan["actions"][0]
        self.assertEqual(action["action"], "reactivate")
        self.assertIn({"key": "revoked", "value": ["false"]}, action["changes"])
        self.assertIn({"key": "x_opencti_score", "value": ["50"]}, action["changes"])

        class FakeOpenCTI(MODULE.OpenCTI):
            def __init__(self):
                pass

            def patch(self, indicator_id, changes):
                return apply_changes(node, changes)

        result = FakeOpenCTI().apply_action(action, 50)
        self.assertFalse(result["revoked"])
        self.assertEqual(result["x_opencti_score"], 50)
        self.assertEqual(result["valid_until"], MODULE.iso_utc(NOW + 900))

    def test_revoke_only_managed_inactive_indicator(self):
        _, inactive, _ = MODULE.load_snapshot(self.db_path, NOW)
        entry = inactive["[ipv4-addr:value = '192.0.2.50']"]
        node = managed_node(entry)
        plan = MODULE.build_plan({}, inactive, [node], 50)
        self.assertEqual(plan["stats"]["revoke_candidates"], 1)
        action = plan["actions"][0]
        self.assertEqual(action["changes"], [{"key": "revoked", "value": ["true"]}])

        class FakeOpenCTI(MODULE.OpenCTI):
            def __init__(self):
                pass

            def patch(self, indicator_id, changes):
                return apply_changes(node, changes)

        self.assertTrue(FakeOpenCTI().apply_action(action, 50)["revoked"])

    def test_external_indicator_is_never_adopted_or_revoked(self):
        active, inactive, _ = MODULE.load_snapshot(self.db_path, NOW)
        active_entry = self.entry("example.com")
        inactive_entry = inactive["[ipv4-addr:value = '192.0.2.50']"]
        external_active = managed_node(active_entry, description="TrafficLens seed")
        external_inactive = managed_node(inactive_entry, description="TrafficLens seed")
        plan = MODULE.build_plan(active, inactive, [external_active, external_inactive], 50)
        self.assertEqual(plan["stats"]["external_existing"], 1)
        self.assertEqual(plan["stats"]["revoke_candidates"], 0)
        self.assertFalse(any(a.get("node", {}).get("pattern") == external_active["pattern"] for a in plan["actions"]))

    def test_missing_managed_indicator_is_reported_but_not_revoked(self):
        entry = self.entry("example.com")
        plan = MODULE.build_plan({}, {}, [managed_node(entry)], 50)
        self.assertEqual(plan["stats"]["missing_from_blockboard"], 1)
        self.assertEqual(plan["actions"], [])

    def test_duplicate_pattern_is_a_conflict_and_is_not_modified(self):
        entry = self.entry("example.com")
        first = managed_node(entry, id="one")
        second = managed_node(entry, id="two")
        plan = MODULE.build_plan(self.active(), {}, [first, second], 50)
        self.assertEqual(plan["stats"]["conflicts"], 1)
        self.assertFalse(any(a["entry"]["pattern"] == entry["pattern"] for a in plan["actions"]))

    def test_dry_run_reports_changes_without_mutations_or_state(self):
        existing = managed_node(self.entry("example.com"))

        class FakeOpenCTI(MODULE.OpenCTI):
            def __init__(self, url, token, timeout=90):
                pass

            def existing_indicators(self):
                return [copy.deepcopy(existing)]

            def apply_action(self, action, score):
                raise AssertionError("dry-run must not mutate OpenCTI")

        result = self.run_main(FakeOpenCTI)
        self.assertEqual(result, 0)
        report = json.loads(self.report_path.read_text(encoding="utf-8"))
        self.assertEqual(report["mode"], "dry-run")
        self.assertEqual(report["stats"]["already_in_opencti"], 1)
        self.assertEqual(report["stats"]["create_candidates"], 2)
        self.assertFalse(self.state_path.exists())

    def test_explicit_audit_is_read_only(self):
        class FakeOpenCTI(MODULE.OpenCTI):
            def __init__(self, url, token, timeout=90):
                pass

            def existing_indicators(self):
                return []

            def apply_action(self, action, score):
                raise AssertionError("audit must not mutate OpenCTI")

        self.assertEqual(self.run_main(FakeOpenCTI, "--audit"), 0)
        self.assertEqual(json.loads(self.report_path.read_text())["mode"], "audit")
        self.assertFalse(self.state_path.exists())

    def test_second_apply_has_no_candidates_and_writes_last_seen_state(self):
        class StatefulOpenCTI(MODULE.OpenCTI):
            nodes = []
            create_calls = 0

            def __init__(self, url, token, timeout=90):
                pass

            def existing_indicators(self):
                return copy.deepcopy(self.nodes)

            def apply_action(self, action, score):
                entry = action["entry"]
                if action["action"] == "create":
                    type(self).create_calls += 1
                    node = managed_node(entry, id="new-" + str(type(self).create_calls))
                    self.nodes.append(node)
                    return copy.deepcopy(node)
                node = next(n for n in self.nodes if n["id"] == action["node"]["id"])
                return apply_changes(node, action["changes"])

        first = self.run_main(StatefulOpenCTI, "--apply")
        second = self.run_main(StatefulOpenCTI, "--apply")
        self.assertEqual((first, second), (0, 0))
        self.assertEqual(StatefulOpenCTI.create_calls, 3)
        report = json.loads(self.report_path.read_text(encoding="utf-8"))
        self.assertEqual(report["stats"]["candidates"], 0)
        self.assertEqual(report["stats"]["unchanged"], 3)
        state = json.loads(self.state_path.read_text(encoding="utf-8"))
        self.assertEqual(len(state["patterns"]), 3)
        self.assertTrue(all(v["last_seen"] == MODULE.iso_utc(NOW) for v in state["patterns"].values()))

    def test_limit_applies_to_all_action_types(self):
        class StatefulOpenCTI(MODULE.OpenCTI):
            nodes = []

            def __init__(self, url, token, timeout=90):
                pass

            def existing_indicators(self):
                return copy.deepcopy(self.nodes)

            def apply_action(self, action, score):
                node = managed_node(action["entry"], id="new-1")
                self.nodes.append(node)
                return copy.deepcopy(node)

        self.assertEqual(self.run_main(StatefulOpenCTI, "--apply", "--limit", "1"), 0)
        report = json.loads(self.report_path.read_text(encoding="utf-8"))
        self.assertEqual(report["stats"]["selected"], 1)
        self.assertEqual(report["stats"]["created"], 1)
        self.assertEqual(report["stats"]["candidates"], 3)
        state = json.loads(self.state_path.read_text(encoding="utf-8"))
        self.assertFalse(state["complete"])
        self.assertNotIn("last_successful_sync", state)

    def test_apply_stops_on_first_error_without_blind_retry(self):
        class FailingOpenCTI(MODULE.OpenCTI):
            calls = 0

            def __init__(self, url, token, timeout=90):
                pass

            def existing_indicators(self):
                return []

            def apply_action(self, action, score):
                type(self).calls += 1
                raise RuntimeError("simulated timeout")

        result = self.run_main(FailingOpenCTI, "--apply")
        self.assertEqual(result, 1)
        self.assertEqual(FailingOpenCTI.calls, 1)
        report = json.loads(self.report_path.read_text(encoding="utf-8"))
        self.assertIn("simulated timeout", report["failed"]["error"])
        self.assertEqual(report["created"], [])
        self.assertFalse(self.state_path.exists())

    def test_parallel_run_is_rejected_before_api_access(self):
        descriptor = os.open(self.lock_path, os.O_CREAT | os.O_RDWR, 0o600)
        fcntl.flock(descriptor, fcntl.LOCK_EX)

        class NoAPI(MODULE.OpenCTI):
            def __init__(self, url, token, timeout=90):
                raise AssertionError("API must not be constructed while lock is held")

        try:
            result = self.run_main(NoAPI, "--apply")
        finally:
            os.close(descriptor)
        self.assertEqual(result, 2)
        report = json.loads(self.report_path.read_text(encoding="utf-8"))
        self.assertEqual(report["failed"]["action"], "lock")
        self.assertIn("Another sync", report["failed"]["error"])


if __name__ == "__main__":
    unittest.main()
