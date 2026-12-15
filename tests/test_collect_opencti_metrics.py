import importlib.util
import json
from pathlib import Path
import tempfile
import unittest
from unittest import mock


MODULE_PATH = Path(__file__).resolve().parents[1] / "deploy" / "collect-opencti-metrics.py"
SPEC = importlib.util.spec_from_file_location("collect_opencti_metrics", MODULE_PATH)
metrics = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(metrics)


class CollectorTests(unittest.TestCase):
    def test_parse_env_file_does_not_execute_values(self):
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "credentials"
            path.write_text(
                "# comment\nexport OPENCTI_URL='https://example.test'\n"
                "OPENCTI_TOKEN=\"literal-value\"\nINVALID\n",
                encoding="utf-8",
            )
            self.assertEqual(metrics.parse_env_file(path), {
                "OPENCTI_URL": "https://example.test",
                "OPENCTI_TOKEN": "literal-value",
            })

    def test_parse_timestamp_accepts_opencti_utc(self):
        self.assertEqual(metrics.parse_timestamp("1970-01-01T00:00:10.000Z"), 10)
        self.assertEqual(metrics.parse_timestamp(None), 0)
        self.assertEqual(metrics.parse_timestamp("invalid"), 0)

    def test_registry_escapes_labels(self):
        registry = metrics.Registry()
        registry.add("test_metric", 1, "Test help", labels={"queue": 'a"b\\c\nd'})
        rendered = registry.render()
        self.assertIn('queue="a\\"b\\\\c\\nd"', rendered)
        self.assertIn("# TYPE test_metric gauge", rendered)

    def test_indicator_lifecycle_and_pagination(self):
        pages = [
            {"indicators": {
                "pageInfo": {"globalCount": 3, "hasNextPage": True, "endCursor": "next"},
                "edges": [{"node": {"id": "1", "revoked": False, "valid_until": None}}],
            }},
            {"indicators": {
                "pageInfo": {"globalCount": 3, "hasNextPage": False, "endCursor": "end"},
                "edges": [
                    {"node": {"id": "2", "revoked": True, "valid_until": None}},
                    {"node": {"id": "3", "revoked": False, "valid_until": "1970-01-01T00:00:01.000Z"}},
                ],
            }},
        ]
        with mock.patch.object(metrics, "graphql", side_effect=pages) as query:
            total, counts = metrics.collect_indicators("https://example.test", "token", now=100)
        self.assertEqual(total, 3)
        self.assertEqual(counts, {"active": 1, "expired": 1, "revoked": 1})
        self.assertEqual(query.call_count, 2)
        self.assertIsNone(query.call_args_list[0].args[3]["after"])
        self.assertEqual(query.call_args_list[1].args[3]["after"], "next")

    def test_live_indicator_count_change_returns_scanned_total(self):
        page = {"indicators": {
            "pageInfo": {"globalCount": 3, "hasNextPage": False, "endCursor": "end"},
            "edges": [{"node": {"id": "1", "revoked": False, "valid_until": None}}],
        }}
        with mock.patch.object(metrics, "graphql", return_value=page):
            total, counts = metrics.collect_indicators("https://example.test", "token")
        self.assertEqual(total, 1)
        self.assertEqual(sum(counts.values()), total)

    def test_containers_match_current_podman_compose_names(self):
        self.assertIn("opencti-opencti-1", metrics.CONTAINERS)
        self.assertIn("opencti-rabbitmq-1", metrics.CONTAINERS)
        self.assertNotIn("opencti_opencti_1", metrics.CONTAINERS)
        self.assertNotIn("opencti_opensearch_1", metrics.CONTAINERS)

    def test_rabbitmq_uses_current_compose_container_name(self):
        result = mock.Mock(stdout='[{"name":"queue","messages":2,"consumers":1}]')
        with mock.patch.object(metrics, "run_command", return_value=result) as command:
            metrics.collect_rabbitmq(metrics.Registry())
        self.assertEqual(command.call_args.args[0][:3], [
            "podman", "exec", "opencti-rabbitmq-1",
        ])

    def test_shared_opensearch_uses_host_http_endpoint(self):
        result = mock.Mock(stdout=json.dumps({
            "status": "yellow", "number_of_nodes": 1, "number_of_data_nodes": 1,
            "active_shards": 55, "active_primary_shards": 55,
            "unassigned_shards": 2, "number_of_pending_tasks": 0,
            "active_shards_percent_as_number": 96.5,
        }))
        registry = metrics.Registry()
        with mock.patch.object(metrics, "run_command", return_value=result) as command:
            metrics.collect_opensearch(registry)
        self.assertEqual(command.call_args.args[0], [
            "curl", "-fsS", "--max-time", "20",
            "http://127.0.0.1:9200/_cluster/health",
        ])
        rendered = registry.render()
        self.assertIn("opencti_opensearch_up 1", rendered)
        self.assertIn("opencti_opensearch_cluster_status 1", rendered)
        self.assertIn("opencti_opensearch_unassigned_shards 2", rendered)

    def test_audit_schedule_uses_last_attempt(self):
        self.assertTrue(metrics.audit_is_due({}, 1000, 900))
        self.assertFalse(metrics.audit_is_due({"audit_last_attempt": 200}, 1000, 900))
        self.assertTrue(metrics.audit_is_due({"audit_last_attempt": 99}, 1000, 900))

    def test_sync_metrics_distinguishes_missing_state(self):
        with tempfile.TemporaryDirectory() as directory:
            with mock.patch.object(metrics, "OPENCTI_DIR", Path(directory)):
                registry = metrics.Registry()
                metrics.collect_sync_metrics(registry)
                rendered = registry.render()
                self.assertIn("opencti_blockboard_sync_state_present 0", rendered)
                self.assertIn("opencti_blockboard_last_successful_sync_timestamp_seconds 0", rendered)

    def test_audit_metrics_export_candidate_counts(self):
        registry = metrics.Registry()
        metrics.collect_audit_metrics(registry, {
            "audit_success": 1,
            "audit_last_attempt": 100,
            "audit_last_success": 99,
            "audit_stats": {"unique_iocs": 10, "reactivation_candidates": 2},
        })
        rendered = registry.render()
        self.assertIn('kind="unique_iocs"', rendered)
        self.assertIn("opencti_blockboard_audit_objects{kind=\"unique_iocs\"} 10", rendered)
        self.assertIn("opencti_blockboard_audit_objects{kind=\"reactivation_candidates\"} 2", rendered)
        self.assertIn("opencti_blockboard_audit_last_success_timestamp_seconds 99", rendered)

    def test_audit_command_never_contains_apply(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            monitoring = root / "monitoring"
            monitoring.mkdir()
            (root / "SYNC_CREDENTIALS.txt").write_text(
                "OPENCTI_TOKEN=test-token\nOPENCTI_URL=https://example.test\n", encoding="utf-8"
            )
            report = {"mode": "audit", "failed": None, "stats": {"unique_iocs": 1}}

            def fake_run(args, timeout, env):
                self.assertIn("--audit", args)
                self.assertNotIn("--apply", args)
                self.assertNotIn("OPENCTI_ADMIN_TOKEN", env)
                Path(args[-1]).write_text(json.dumps(report), encoding="utf-8")
                return mock.Mock(stdout="", stderr="")

            state = {}
            with mock.patch.object(metrics, "OPENCTI_DIR", root), \
                 mock.patch.object(metrics, "MONITORING_DIR", monitoring), \
                 mock.patch.object(metrics, "run_command", side_effect=fake_run):
                metrics.run_blockboard_audit(state, 100)
            self.assertEqual(state["audit_success"], 1)
            self.assertEqual(state["audit_stats"]["unique_iocs"], 1)
            self.assertTrue((monitoring / "blockboard-audit.json").exists())


if __name__ == "__main__":
    unittest.main()
