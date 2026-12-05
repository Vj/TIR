import base64
import csv
import http.server
import json
import subprocess
import sys
import tempfile
import threading
import unittest
from pathlib import Path
from unittest.mock import patch

from aai_bridge import TIRToolbox
from core.models import AuditSession, CheckStatus, Finding, Severity
from engines.api.api_security_engine import APISecurityEngine
from engines.dynamic.device_matrix import DeviceCompatibilityMatrix
from engines.dynamic.runtime_inspection_engine import RuntimeInspectionEngine
from engines.logic.business_logic_engine import BusinessLogicEngine
from reporting.exporters import export_findings
from reporting.generator import ReportGenerator


class _MockAPIHandler(http.server.BaseHTTPRequestHandler):
    def log_message(self, format, *args):
        pass

    def do_GET(self):
        auth = self.headers.get("Authorization", "")
        if self.path == "/orders/1001":
            if auth in ("Bearer tokenA", "Bearer tokenB"):
                self.send_response(200)
                self.send_header("Content-Type", "application/json")
                self.send_header("Access-Control-Allow-Origin", "https://untrusted.example")
                self.send_header("Access-Control-Allow-Credentials", "true")
                self.end_headers()
                self.wfile.write(b'{"order_id": 1001, "owner": "A"}')
            else:
                self.send_response(401)
                self.end_headers()
        elif self.path == "/admin/users":
            if auth == "Bearer tokenB":
                self.send_response(200)
                self.end_headers()
                self.wfile.write(b'{"users": []}')
            else:
                self.send_response(403)
                self.end_headers()
        else:
            self.send_response(200)
            self.end_headers()
            self.wfile.write(b"ok")

    def do_POST(self):
        if self.path == "/graphql":
            self.send_response(200)
            self.send_header("Content-Type", "application/json")
            self.end_headers()
            self.wfile.write(b'{"data":{"__schema":{"types":[{"name":"User"}]}}}')
        else:
            self.send_response(404)
            self.end_headers()


class TestAPILogicReportingCLI(unittest.TestCase):
    def test_openapi_and_jwt_and_controlled_bola_bfla(self):
        engine = APISecurityEngine()

        # JWT checks
        header = base64.urlsafe_b64encode(b'{"alg":"none","typ":"JWT"}').decode().rstrip("=")
        payload = base64.urlsafe_b64encode(b'{"sub":"1","password":"leak"}').decode().rstrip("=")
        jwt_findings = engine.analyze_jwt(f"{header}.{payload}.")
        self.assertEqual(jwt_findings[0].severity, Severity.CRITICAL)
        self.assertEqual(jwt_findings[0].status, CheckStatus.FAIL)

        # OpenAPI spec checks
        with tempfile.TemporaryDirectory() as tmp:
            spec_file = Path(tmp) / "openapi.json"
            spec_file.write_text(json.dumps({
                "openapi": "3.0.0",
                "servers": [{"url": "http://api.example.test"}],
                "components": {
                    "securitySchemes": {
                        "ApiKeyAuth": {"type": "apiKey", "in": "query", "name": "api_key"},
                        "OAuth": {"type": "oauth2", "flows": {"implicit": {"authorizationUrl": "http://auth.example.test/oauth"}}},
                    }
                },
                "paths": {
                    "/debug/health": {"get": {"responses": {"200": {"description": "ok"}}}},
                    "/users/profile": {
                        "post": {
                            "requestBody": {
                                "content": {
                                    "application/json": {"schema": {"properties": {"role": {"type": "string"}}}},
                                    "multipart/form-data": {"schema": {"type": "object"}},
                                }
                            }
                        }
                    },
                },
            }), encoding="utf-8")
            spec_findings = engine.audit_openapi_spec(str(spec_file))
            spec_ids = {f.check_id for f in spec_findings}
            self.assertTrue({"API-SPEC-01", "AND-API-01", "API-AUTH-01", "AND-API-05", "API-OAUTH-01", "API-MASS-01", "API-UPLOAD-01"}.issubset(spec_ids))

        # Controlled BOLA/BFLA/CORS/GraphQL against mock HTTP server
        server = http.server.ThreadingHTTPServer(("127.0.0.1", 0), _MockAPIHandler)
        thread = threading.Thread(target=server.serve_forever, daemon=True)
        thread.start()
        try:
            port = server.server_address[1]
            cfg = {
                "base_url": f"http://127.0.0.1:{port}",
                "test_accounts": {
                    "account_a": {"headers": {"Authorization": "Bearer tokenA"}},
                    "account_b": {"headers": {"Authorization": "Bearer tokenB"}},
                },
                "bola_checks": [{"path": "/orders/1001", "method": "GET"}],
                "bfla_checks": [{"path": "/admin/users", "method": "GET"}],
                "endpoints": ["/orders/1001"],
                "graphql_endpoint": "/graphql",
                "rate_limit_endpoint": "/orders/1001",
            }
            dyn_findings = engine.audit_authorized_endpoints(cfg)
            dyn_ids = {f.check_id for f in dyn_findings}
            self.assertTrue({"API-BOLA-01", "API-BFLA-01", "API-CORS-01", "API-GRAPHQL-01", "API-RATE-01"}.issubset(dyn_ids))
        finally:
            server.shutdown()
            server.server_close()

    def test_business_logic_workflow(self):
        with tempfile.TemporaryDirectory() as tmp:
            wf_path = Path(tmp) / "wf.json"
            tpl = BusinessLogicEngine.generate_workflow_template(str(wf_path))
            self.assertEqual(len(tpl["cases"]), 15)
            tpl["cases"][0]["tested"] = True
            tpl["cases"][0]["is_vulnerable"] = True
            tpl["cases"][0]["endpoint"] = "/checkout"
            tpl["cases"][0]["test_payload"] = '{"price": 0.01}'
            tpl["cases"][0]["observed_response"] = '{"status": "accepted"}'
            wf_path.write_text(json.dumps(tpl), encoding="utf-8")

            findings = BusinessLogicEngine.evaluate_workflow_results(str(wf_path))
            self.assertEqual(len(findings), 15)
            self.assertEqual(findings[0].status, CheckStatus.FAIL)
            self.assertEqual(findings[1].status, CheckStatus.PENDING)

    def test_reporting_csv_html_xss_and_redaction(self):
        finding = Finding(
            check_id="TEST-01",
            title="<script>alert(1)</script>",
            category="MASVS-CRYPTO",
            tab_index=3,
            severity=Severity.HIGH,
            status=CheckStatus.FAIL,
            description="Test XSS escaping",
            evidence="Authorization: Bearer secret_token_12345678",
            remediation="Use strong tokens",
            remediation_example="SecureCode()",
            retest_procedure="Re-run scan",
        )
        session = AuditSession(
            session_id="S-1",
            target_apk="demo.apk",
            package_name="com.demo",
            version_name="1.0",
            timestamp="2026-12-05",
            findings=[finding],
        )
        with tempfile.TemporaryDirectory() as tmp:
            tmp_path = Path(tmp)
            baseline_file = tmp_path / "prev.json"
            export_findings([], str(baseline_file), "json")

            html_file = tmp_path / "out.html"
            csv_file = tmp_path / "out.csv"
            ReportGenerator().export(
                session,
                str(html_file),
                "html",
                baseline_path=str(baseline_file),
                redact=True,
                history_entries=[{"session_id": "S-0", "timestamp": "2026-12-01", "version_name": "0.9", "report_version": "1.0", "completion_status": "completed", "total_findings": 2, "fail_count": 1}],
            )
            html_text = html_file.read_text(encoding="utf-8")
            self.assertNotIn("<script>alert(1)</script>", html_text)
            self.assertIn("&lt;script&gt;alert(1)&lt;/script&gt;", html_text)
            self.assertNotIn("secret_token_12345678", html_text)
            self.assertIn("Workspace Automation Coverage Matrix", html_text)
            self.assertIn("Regression Baseline", html_text)
            self.assertIn("S-0", html_text)

            export_findings([finding], str(csv_file), "csv", redact=True)
            with csv_file.open("r", encoding="utf-8") as fh:
                rows = list(csv.reader(fh))
            self.assertEqual(len(rows), 2)
            self.assertNotIn("secret_token_12345678", rows[1][17])

    def test_dynamic_device_matrix_and_runtime_inspection_mocked(self):
        with patch("engines.dynamic.device_matrix.safe_run_command") as mock_cmd:
            mock_cmd.return_value = subprocess.CompletedProcess(["adb"], 0, stdout="34\n", stderr="")
            matrix = DeviceCompatibilityMatrix("emulator-5554").probe()
            self.assertEqual(matrix["environment_type"], "Emulator")
            self.assertEqual(matrix["api_level"], 34)
            self.assertTrue(matrix["compatibility_matrix"]["emulator_call_simulation"]["supported"])

        with patch("engines.dynamic.runtime_inspection_engine.safe_run_command") as mock_run:
            mock_run.return_value = subprocess.CompletedProcess(
                ["adb"],
                0,
                stdout="RUNNING=true\nPID=1234\nUID=10123\nPACKAGE_INSTALLED=true\nGRANTED_PERMS=\nRUNNING_SERVICES=\nSANDBOX_ACCESS=restricted\n",
                stderr="",
            )
            findings = RuntimeInspectionEngine("com.example.app", "emulator-5554").audit()
            self.assertEqual(len(findings), 2)
            self.assertEqual(findings[1].status, CheckStatus.NEEDS_REVIEW)

    def test_cli_subcommands_and_toolbox_offline(self):
        with tempfile.TemporaryDirectory() as tmp:
            tmp_path = Path(tmp)
            wf = tmp_path / "logic.json"
            cov = tmp_path / "cov.json"
            res1 = subprocess.run([sys.executable, "app.py", "logic-template", "--output", str(wf)], capture_output=True, text=True)
            self.assertEqual(res1.returncode, 0, res1.stderr)
            self.assertTrue(wf.is_file())

            res2 = subprocess.run([sys.executable, "app.py", "coverage", "--output", str(cov)], capture_output=True, text=True)
            self.assertEqual(res2.returncode, 0, res2.stderr)
            cov_data = json.loads(cov.read_text(encoding="utf-8"))
            self.assertEqual(len(cov_data["workspace_coverage_matrix"]), 13)

        jwt_json = json.loads(TIRToolbox.analyze_jwt("bad.token"))
        self.assertEqual(jwt_json[0]["check_id"], "API-JWT-01")


if __name__ == "__main__":
    unittest.main()
