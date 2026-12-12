import http.server
import json
import tempfile
import threading
import unittest
import zipfile
from pathlib import Path
from unittest.mock import MagicMock, patch

from core.models import CheckStatus, Severity
from engines.api.api_security_engine import APISecurityEngine
from engines.dynamic.logcat_watcher import LogcatWatcher
from engines.dynamic.root_isolation_engine import RootIsolationEngine
from engines.dynamic.storage_engine import StorageEngine
from engines.static.dex_analyzer import DexAnalyzer
from engines.static.framework_engine import FrameworkEngine
from engines.static.intake_engine import IntakeEngine
from engines.static.manifest_audit_engine import ManifestAuditEngine
from engines.static.secrets_engine import CloudSecretsEngine


class _GapAPIHandler(http.server.BaseHTTPRequestHandler):
    def log_message(self, format, *args):
        pass

    def do_GET(self):
        if self.path == "/pos/orders/orders/":
            self.send_response(200)
            self.send_header("Server", "Django/5.1.1")
            self.send_header("Set-Cookie", "sessionid=abc123")
            self.send_header("Access-Control-Allow-Origin", "https://untrusted.example")
            self.send_header("Access-Control-Allow-Methods", "GET, POST, DELETE, PUT")
            self.send_header("Access-Control-Allow-Headers", "Kiosk-token, Store-code, Authorization")
            self.end_headers()
            self.wfile.write(b'{"order_id": 11142461, "customer": "test"}')
        elif self.path == "/_tir_nonexistent_404_check/":
            self.send_response(404)
            self.end_headers()
            self.wfile.write(b"Using the URLconf defined in project.urls (DEBUG = True)")
        elif self.path == "/admin/":
            self.send_response(200)
            self.end_headers()
            self.wfile.write(b"<html><title>Admin Dashboard</title></html>")
        else:
            self.send_response(404)
            self.end_headers()

    def do_POST(self):
        if self.path == "/api/v1/orders/create":
            self.send_response(200)
            self.end_headers()
            self.wfile.write(b'{"variant": "large", "charged": 100}')
        else:
            self.send_response(405)
            self.end_headers()


class TestDatasetGaps(unittest.TestCase):
    def test_debug_cert_and_manifest_legacy_nsc_flag_secure(self):
        findings = IntakeEngine.audit_intake_findings({
            "signing_schemes": ["v1", "v2"],
            "sha256": "a" * 64,
            "sha512": "b" * 128,
            "certificate": {"subject": "CN=Android Debug,O=Android,C=US", "issuer": "CN=Android Debug,O=Android,C=US", "fingerprint_sha256": "deadbeef"},
            "suspicious_package_indicators": [],
        })
        dbg = [f for f in findings if f.check_id == "AND-RECON-01" and f.status == CheckStatus.FAIL]
        self.assertEqual(len(dbg), 1)
        self.assertEqual(dbg[0].severity, Severity.HIGH)

        with tempfile.TemporaryDirectory() as tmp:
            apk = Path(tmp) / "gap_manifest.apk"
            manifest = (
                '<manifest xmlns:android="http://schemas.android.com/apk/res/android" package="com.demo.gap">'
                '<application android:requestLegacyExternalStorage="true">'
                '<activity android:name=".LoginActivity"/>'
                '</application></manifest>'
            )
            with zipfile.ZipFile(apk, "w") as zf:
                zf.writestr("classes.dex", b"Lcom/demo/gap/LoginActivity;->onCreate()V")
            m_findings = ManifestAuditEngine(str(apk), manifest).audit()
            m_ids = {f.check_id for f in m_findings}
            self.assertTrue({"STA-MANIFEST-LEGACY-STORAGE", "AND-NETW-04", "AND-STOR-08"}.issubset(m_ids))

    def test_low_entropy_key_flutter_webhook_and_per_class_strongbox(self):
        with tempfile.TemporaryDirectory() as tmp:
            apk = Path(tmp) / "gap_static.apk"
            dex_bytes = (
                b'Lcom/demo/Security;->init() passwordKey = "8080808080808080" '
                b'Lcom/demo/BiometricKey;->gen() KeyGenParameterSpec$Builder setIsStrongBoxBacked setUserAuthenticationRequired '
                + b"\x00" * 1700
                + b'Lcom/demo/FlutterKey;->gen() KeyGenParameterSpec$Builder getSharedPreferences '
                b'https://identitytoolkit.googleapis.com/v1/accounts'
            )
            with zipfile.ZipFile(apk, "w") as zf:
                zf.writestr("classes.dex", dex_bytes)
                zf.writestr("lib/arm64-v8a/libapp.so", b"https://admin.example.test/login https://hooks.example.test/webhook/1feffbf3-8094-4b58-9b62-8e0a5f56b5a6")

            sec_findings = CloudSecretsEngine(str(apk)).audit()
            self.assertTrue(any(f.check_id == "AND-CRYP-01" and f.status == CheckStatus.FAIL for f in sec_findings))
            self.assertTrue(any(f.check_id == "STA-CLOUD-FIREBASE" for f in sec_findings))

            fw_findings, _ = FrameworkEngine(str(apk)).audit()
            self.assertTrue(any(f.check_id == "AND-RECON-04" and "Webhook" in f.title for f in fw_findings))

            dex_findings = DexAnalyzer(str(apk)).audit()
            ks_findings = [f for f in dex_findings if f.check_id == "AND-CRYP-02"]
            self.assertTrue(any("FlutterKey" in (f.title or "") for f in ks_findings))
            self.assertTrue(any(f.check_id == "AND-STOR-01" for f in dex_findings))

    def test_logcat_pid_filter_storage_cache_root_and_rot023_memory(self):
        watcher = LogcatWatcher()
        self.assertTrue(watcher._line_matches_target("12-12 08:00:00.123 4567 4567 D OkHttp: POST", "com.demo.dms", ["4567"]))
        watcher._evaluate_line("12-12 08:00:00.123 4567 4567 D Login: password=MyPlainPass123 https://api.test/Authenticate")
        self.assertEqual(len(watcher.captured_findings), 2)
        self.assertNotIn("MyPlainPass123", watcher.captured_findings[0].evidence)

        mock_adb = MagicMock()
        def fake_run_cmd(args):
            cmd_str = " ".join(args)
            if "shared_prefs" in cmd_str and "ls " in cmd_str:
                return "FlutterSharedPreferences.xml"
            if "FlutterSharedPreferences.xml" in cmd_str:
                return '<string name="flutter.user_app_token">eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIxIn0.sig</string>'
            if "find /data/data/" in cmd_str:
                return "/data/data/com.demo.app/cache/http-cache/b4429bd5.1\n/data/data/com.demo.app/files/PersistedInstallation.json"
            if "b4429bd5.1" in cmd_str:
                return '{"phone_no":"9800000000","payment_mode":"CARD","token":"eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIxIn0.sig"}'
            if "PersistedInstallation.json" in cmd_str:
                return '{"authToken":"eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIxIn0.sig"}'
            return ""
        mock_adb.run_cmd.side_effect = fake_run_cmd

        se = StorageEngine(mock_adb, "com.demo.app", "emulator-5554", use_root=True)
        self.assertEqual(len(se.execute_stor_01()), 1)
        self.assertEqual(len(se.execute_stor_03_cache_and_files()), 2)

        ri = RootIsolationEngine("com.demo.app", "emulator-5554", use_root=True)
        with patch.object(ri, "_adb_exec") as mock_exec:
            mock_exec.side_effect = [
                "4755",  # pidof
                "00400000-00410000 r-xp",  # maps
                "-rw------- mem",  # ls -l mem
                "Dumping heap...",  # am dumpheap
                "Authorization: Bearer eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIxIn0.sig1234",  # grep strings
                "",  # rm -f
            ]
            mem_finding = ri.audit_rot_023_process_memory_inspection()
            self.assertEqual(mem_finding.status, CheckStatus.FAIL)
            self.assertEqual(mem_finding.severity, Severity.CRITICAL)
            self.assertNotIn("sig1234", mem_finding.evidence)

    def test_sok_and_burgerking_api_method_tamper_cookies_debug_logic(self):
        server = http.server.ThreadingHTTPServer(("127.0.0.1", 0), _GapAPIHandler)
        thread = threading.Thread(target=server.serve_forever, daemon=True)
        thread.start()
        try:
            port = server.server_address[1]
            cfg = {
                "base_url": f"http://127.0.0.1:{port}",
                "test_accounts": {"account_a": {"headers": {"Authorization": "Bearer A"}}},
                "bola_checks": [{"path": "/pos/orders/orders/", "method": "POST"}],
                "endpoints": ["/pos/orders/orders/"],
                "check_debug_mode": True,
                "check_admin_paths": True,
                "logic_tamper_checks": [
                    {"name": "Meal Variant Price Tamper", "path": "/api/v1/orders/create", "method": "POST", "tampered_payload": {"variant_id": "large", "price": 1}}
                ],
            }
            findings = APISecurityEngine().audit_authorized_endpoints(cfg)
            ids = {f.check_id for f in findings}
            self.assertTrue({"API-METHOD-01", "API-CORS-01", "API-COOKIE-01", "API-FINGERPRINT-01", "API-DEBUG-01", "API-AUTH-01", "BL-API-01"}.issubset(ids))
        finally:
            server.shutdown()
            server.server_close()


if __name__ == "__main__":
    unittest.main()
