import importlib.util
import json
import sqlite3
import tempfile
import unittest
from pathlib import Path

MODULE_PATH = Path(__file__).parents[1] / "deploy" / "sync_blockboard_opencti.py"
SPEC = importlib.util.spec_from_file_location("sync_blockboard_opencti", MODULE_PATH)
MODULE = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(MODULE)

NOW = 1_800_000_000.0


class SyncBlockBoardTest(unittest.TestCase):
    def setUp(self):
        self.tempdir = tempfile.TemporaryDirectory()
        self.db_path = Path(self.tempdir.name) / "blockboard.db"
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

    def test_load_normalizes_filters_and_deduplicates(self):
        entries, stats = MODULE.load_blocks(self.db_path, NOW)
        by_value = {entry["value"]: entry for entry in entries}
        self.assertEqual(stats["active_rows"], 6)
        self.assertEqual(stats["unique_iocs"], 3)
        self.assertEqual(stats["expired"], 1)
        self.assertEqual(stats["invalid"], 1)
        self.assertEqual(stats["duplicate_rows"], 1)
        self.assertEqual(by_value["203.0.113.10"]["id"], 1)
        self.assertEqual(by_value["example.com"]["pattern"], "[domain-name:value = 'example.com']")
        self.assertEqual(by_value["2001:db8::1"]["pattern"], "[ipv6-addr:value = '2001:db8::1']")
        self.assertIsNone(by_value["2001:db8::1"]["expires"])

    def test_create_preserves_source_reason_and_validity(self):
        entries, _ = MODULE.load_blocks(self.db_path, NOW)
        entry = next(item for item in entries if item["value"] == "example.com")
        calls = []

        class FakeOpenCTI(MODULE.OpenCTI):
            def __init__(self):
                pass

            def graphql(self, query, variables=None):
                calls.append((query, variables))
                return {"indicatorAdd": {"id": "indicator-1", **variables["input"]}}

        created = FakeOpenCTI().create(entry, 50)
        input_data = calls[0][1]["input"]
        self.assertEqual(created["id"], "indicator-1")
        self.assertEqual(input_data["x_opencti_score"], 50)
        self.assertEqual(input_data["pattern"], "[domain-name:value = 'example.com']")
        self.assertEqual(input_data["valid_from"], MODULE.iso_utc(NOW - 90))
        self.assertEqual(input_data["valid_until"], MODULE.iso_utc(NOW + 900))
        self.assertIn("feedpipe:test", input_data["description"])
        self.assertIn("Phishing", input_data["description"])
        self.assertIn("BlockBoard active block #2", input_data["description"])

    def test_second_apply_skips_everything_already_created(self):
        report_path = Path(self.tempdir.name) / "apply.json"

        class StatefulOpenCTI(MODULE.OpenCTI):
            patterns = set()
            created = []

            def __init__(self, url, token, timeout=90):
                pass

            def existing_patterns(self):
                return set(self.patterns)

            def create(self, entry, score):
                self.patterns.add(entry["pattern"])
                self.created.append(entry["pattern"])
                return {"id": f"indicator-{len(self.created)}", "pattern": entry["pattern"]}

        original = MODULE.OpenCTI
        original_time = MODULE.time.time
        MODULE.OpenCTI = StatefulOpenCTI
        MODULE.time.time = lambda: NOW
        try:
            first = MODULE.main([
                "--db", str(self.db_path), "--token", "test", "--apply", "--report", str(report_path)
            ])
            second = MODULE.main([
                "--db", str(self.db_path), "--token", "test", "--apply", "--report", str(report_path)
            ])
        finally:
            MODULE.OpenCTI = original
            MODULE.time.time = original_time
        self.assertEqual(first, 0)
        self.assertEqual(second, 0)
        self.assertEqual(len(StatefulOpenCTI.created), 3)
        self.assertEqual(len(StatefulOpenCTI.created), len(set(StatefulOpenCTI.created)))
        self.assertEqual(json.loads(report_path.read_text(encoding="utf-8"))["stats"]["candidates"], 0)

    def test_apply_stops_on_first_error_without_blind_retry(self):
        report_path = Path(self.tempdir.name) / "failure.json"

        class FailingOpenCTI(MODULE.OpenCTI):
            calls = 0

            def __init__(self, url, token, timeout=90):
                pass

            def existing_patterns(self):
                return set()

            def create(self, entry, score):
                type(self).calls += 1
                raise RuntimeError("simulated timeout")

        original = MODULE.OpenCTI
        original_time = MODULE.time.time
        MODULE.OpenCTI = FailingOpenCTI
        MODULE.time.time = lambda: NOW
        try:
            result = MODULE.main([
                "--db", str(self.db_path), "--token", "test", "--apply", "--report", str(report_path)
            ])
        finally:
            MODULE.OpenCTI = original
            MODULE.time.time = original_time
        self.assertEqual(result, 1)
        self.assertEqual(FailingOpenCTI.calls, 1)
        report = json.loads(report_path.read_text(encoding="utf-8"))
        self.assertIn("simulated timeout", report["failed"]["error"])
        self.assertEqual(report["created"], [])

    def test_create_patches_lifecycle_generated_valid_until(self):
        entries, _ = MODULE.load_blocks(self.db_path, NOW)
        entry = next(item for item in entries if item["value"] == "example.com")
        calls = []

        class FakeOpenCTI(MODULE.OpenCTI):
            def __init__(self):
                pass

            def graphql(self, query, variables=None):
                calls.append((query, variables))
                if "indicatorAdd" in query:
                    return {"indicatorAdd": {
                        "id": "indicator-1", "pattern": entry["pattern"],
                        "valid_from": variables["input"]["valid_from"],
                        "valid_until": "2030-01-01T00:00:00.000Z",
                    }}
                self.last_patch = variables
                return {"indicatorFieldPatch": {
                    "id": "indicator-1",
                    "valid_from": MODULE.iso_utc(NOW - 90),
                    "valid_until": variables["input"][0]["value"][0],
                }}

        api = FakeOpenCTI()
        created = api.create(entry, 50)
        self.assertEqual(len(calls), 2)
        self.assertEqual(api.last_patch["id"], "indicator-1")
        self.assertEqual(api.last_patch["input"], [{
            "key": "valid_until", "value": [MODULE.iso_utc(NOW + 900)]
        }])
        self.assertEqual(created["valid_until"], MODULE.iso_utc(NOW + 900))

    def test_permanent_block_has_no_invented_expiration(self):
        entries, _ = MODULE.load_blocks(self.db_path, NOW)
        entry = next(item for item in entries if item["value"] == "2001:db8::1")
        captured = {}

        class FakeOpenCTI(MODULE.OpenCTI):
            def __init__(self):
                pass

            def graphql(self, query, variables=None):
                captured.update(variables["input"])
                return {"indicatorAdd": {"id": "indicator-2", **variables["input"]}}

        FakeOpenCTI().create(entry, 50)
        self.assertNotIn("valid_until", captured)

    def test_main_defaults_to_dry_run_and_reports_overlap(self):
        entries, _ = MODULE.load_blocks(self.db_path, NOW)
        existing = {entries[0]["pattern"]}
        report_path = Path(self.tempdir.name) / "report.json"

        class FakeOpenCTI(MODULE.OpenCTI):
            def __init__(self, url, token, timeout=90):
                pass

            def existing_patterns(self):
                return set(existing)

            def create(self, entry, score):
                raise AssertionError("dry-run must not create indicators")

        original = MODULE.OpenCTI
        original_time = MODULE.time.time
        MODULE.OpenCTI = FakeOpenCTI
        MODULE.time.time = lambda: NOW
        try:
            result = MODULE.main([
                "--db", str(self.db_path), "--token", "test", "--report", str(report_path)
            ])
        finally:
            MODULE.OpenCTI = original
            MODULE.time.time = original_time
        self.assertEqual(result, 0)
        report = json.loads(report_path.read_text(encoding="utf-8"))
        self.assertEqual(report["mode"], "dry-run")
        self.assertEqual(report["stats"]["already_in_opencti"], 1)
        self.assertEqual(report["stats"]["candidates"], 2)
        self.assertEqual(report["created"], [])


if __name__ == "__main__":
    unittest.main()
