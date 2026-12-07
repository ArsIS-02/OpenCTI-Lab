import json
import os
from pathlib import Path
import subprocess
import tempfile
import textwrap
import unittest


SCRIPT = Path(__file__).resolve().parents[1] / "deploy/check-opensearch-security.sh"


class CheckOpenSearchSecurityTest(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.root = Path(self.temp.name)
        self.opencti = self.root / "opencti"
        self.pki = self.opencti / "security/pki"
        self.fake_bin = self.root / "bin"
        self.pki.mkdir(parents=True)
        self.fake_bin.mkdir()
        (self.opencti / ".env").write_text(
            "COMPOSE_PROJECT_NAME=opencti\n"
            "OPENCTI_BASE_URL=https://opencti.test\n"
            "OPENSEARCH_ADMIN_PASSWORD=unit-admin-secret\n"
            "OPENSEARCH_OPENCTI_PASSWORD=unit-opencti-secret\n",
            encoding="utf-8",
        )
        (self.opencti / "security/opensearch.yml").write_text(
            "plugins.security.disabled: false\n"
            "plugins.security.ssl.http.enabled: true\n"
            "plugins.security.ssl.transport.pemcert_filepath: security/node.pem\n",
            encoding="utf-8",
        )
        for name in ("root-ca.pem", "node.pem", "admin.pem"):
            (self.pki / name).write_text("fixture certificate\n", encoding="utf-8")

        self.role = {
            "opencti_platform": {
                "cluster_permissions": [
                    "cluster_composite_ops",
                    "cluster_manage_index_templates",
                    "cluster_manage_pipelines",
                    "cluster_monitor",
                ],
                "index_permissions": [
                    {"index_patterns": ["opencti*"], "allowed_actions": ["indices_all"]}
                ],
            }
        }
        self._write_executable("curl", "#!/usr/bin/env bash\nprintf '%s' \"${MOCK_UI_CODE:-200}\"\n")
        self._write_executable("openssl", textwrap.dedent(
            """
            #!/usr/bin/env python3
            import os
            from pathlib import Path
            import sys

            args = sys.argv[1:]
            if args[0] == "verify":
                raise SystemExit(int(os.environ.get("MOCK_VERIFY_RC", "0")))
            name = Path(args[2]).name.removesuffix(".pem")
            if "-enddate" in args:
                print("notAfter=Dec  4 12:39:39 2036 GMT")
                raise SystemExit(0)
            if "-checkend" in args:
                seconds = args[-1]
                expired = set(filter(None, os.environ.get("MOCK_EXPIRED_CERTS", "").split(",")))
                warning = set(filter(None, os.environ.get("MOCK_WARNING_CERTS", "").split(",")))
                if seconds == "0" and name in expired:
                    raise SystemExit(1)
                if seconds != "0" and name in warning:
                    raise SystemExit(1)
                raise SystemExit(0)
            raise SystemExit(2)
            """
        ).lstrip())
        self._write_executable("podman", textwrap.dedent(
            """
            #!/usr/bin/env python3
            import json
            import os
            import sys

            args = sys.argv[1:]
            if args[0] == "inspect":
                if ".State.Health.Status" in args[-1]:
                    print(os.environ.get("MOCK_HEALTH", "healthy"))
                else:
                    print(os.environ.get("MOCK_STATUS", "running"))
                raise SystemExit(0)
            if args[0] != "exec":
                raise SystemExit(2)
            container = args[1]
            if container == "opencti_opencti_1":
                raise SystemExit(int(os.environ.get("MOCK_OPENCTI_ENV_RC", "0")))
            joined = "\\0".join(args)
            if "roles/opencti_platform" in joined:
                print(os.environ["MOCK_ROLE_JSON"])
                raise SystemExit(0)
            if "internalusers" in joined:
                key = "MOCK_FORBIDDEN"
                default = "403"
            elif "definitely-wrong-password" in joined:
                key = "MOCK_WRONG"
                default = "401"
            elif "admin:$OPENSEARCH_ADMIN_PASSWORD" in joined:
                key = "MOCK_ADMIN"
                default = "200"
            elif "opencti:$OPENSEARCH_OPENCTI_PASSWORD" in joined:
                key = "MOCK_OPENCTI"
                default = "200"
            else:
                key = "MOCK_UNAUTH"
                default = "401"
            sys.stdout.write(os.environ.get(key, default))
            """
        ).lstrip())

    def _write_executable(self, name, body):
        path = self.fake_bin / name
        path.write_text(body, encoding="utf-8")
        path.chmod(0o755)

    def run_check(self, **overrides):
        env = os.environ.copy()
        env.update({
            "OPENCTI_DIR": str(self.opencti),
            "PATH": str(self.fake_bin) + os.pathsep + env["PATH"],
            "MOCK_ROLE_JSON": json.dumps(self.role),
        })
        env.update({key: str(value) for key, value in overrides.items()})
        result = subprocess.run(
            ["bash", str(SCRIPT)],
            text=True,
            capture_output=True,
            env=env,
            timeout=15,
            check=False,
        )
        combined = result.stdout + result.stderr
        self.assertNotIn("unit-admin-secret", combined)
        self.assertNotIn("unit-opencti-secret", combined)
        return result

    def test_success_checks_certificates_http_role_tls_and_ui(self):
        result = self.run_check()
        self.assertEqual(result.returncode, 0, result.stdout + result.stderr)
        self.assertEqual(result.stdout.count("SECURITY_CERT_OK"), 3)
        self.assertIn("SECURITY_HTTP_OK unauth=401 wrong=401 admin=200 opencti=200 forbidden=403", result.stdout)
        self.assertIn("SECURITY_ROLE_OK role=opencti_platform", result.stdout)
        self.assertIn("SECURITY_OPENCTI_TLS_OK", result.stdout)
        self.assertIn("SECURITY_UI_OK code=200", result.stdout)
        self.assertIn("SECURITY_CHECK_OK", result.stdout)

    def test_certificate_warning_returns_two(self):
        result = self.run_check(MOCK_WARNING_CERTS="node")
        self.assertEqual(result.returncode, 2, result.stdout + result.stderr)
        self.assertIn("SECURITY_CERT_WARNING name=node", result.stdout)
        self.assertIn("SECURITY_CERT_OK name=root-ca", result.stdout)
        self.assertIn("SECURITY_CERT_OK name=admin", result.stdout)
        self.assertIn("SECURITY_CHECK_WARNING certificates expire within 30 days", result.stdout)

    def test_expired_certificate_fails_before_http_checks(self):
        result = self.run_check(MOCK_EXPIRED_CERTS="admin")
        self.assertEqual(result.returncode, 1, result.stdout + result.stderr)
        self.assertIn("SECURITY_CHECK_FAILED admin certificate expired", result.stderr)
        self.assertNotIn("SECURITY_HTTP_OK", result.stdout)

    def test_unexpected_http_code_fails(self):
        result = self.run_check(MOCK_UNAUTH="200")
        self.assertEqual(result.returncode, 1, result.stdout + result.stderr)
        self.assertIn("Unexpected HTTP codes: unauth=200", result.stderr)
        self.assertNotIn("SECURITY_CHECK_OK", result.stdout)

    def test_missing_pipeline_permission_fails(self):
        self.role["opencti_platform"]["cluster_permissions"].remove("cluster_manage_pipelines")
        result = self.run_check()
        self.assertEqual(result.returncode, 1, result.stdout + result.stderr)
        self.assertIn("Missing cluster permissions: ['cluster_manage_pipelines']", result.stderr)
        self.assertIn("SECURITY_CHECK_FAILED OpenCTI role validation failed", result.stderr)

    def test_invalid_opencti_tls_configuration_fails(self):
        result = self.run_check(MOCK_OPENCTI_ENV_RC="1")
        self.assertEqual(result.returncode, 1, result.stdout + result.stderr)
        self.assertIn("SECURITY_CHECK_FAILED OpenCTI TLS/CA configuration is invalid", result.stderr)
        self.assertNotIn("SECURITY_UI_OK", result.stdout)

    def test_unhealthy_opensearch_fails_before_certificate_checks(self):
        result = self.run_check(MOCK_HEALTH="unhealthy")
        self.assertEqual(result.returncode, 1, result.stdout + result.stderr)
        self.assertIn("SECURITY_CHECK_FAILED OpenSearch container is not healthy", result.stderr)
        self.assertNotIn("SECURITY_CERT_OK", result.stdout)

    def test_ui_error_fails_after_security_checks(self):
        result = self.run_check(MOCK_UI_CODE="500")
        self.assertEqual(result.returncode, 1, result.stdout + result.stderr)
        self.assertIn("SECURITY_ROLE_OK", result.stdout)
        self.assertIn("SECURITY_CHECK_FAILED OpenCTI UI returned 500", result.stderr)


if __name__ == "__main__":
    unittest.main()
