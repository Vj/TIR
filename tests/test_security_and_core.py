import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

from engines.dynamic.agent_navigator import AgentNavigator
from engines.dynamic.component_audit_engine import ComponentAuditEngine
from engines.dynamic.intent_fuzzer_engine import IntentFuzzerEngine
from engines.dynamic.network_runtime_engine import NetworkRuntimeEngine
from engines.dynamic.root_environment_engine import RootEnvironmentEngine
from engines.dynamic.root_isolation_engine import RootIsolationEngine
from engines.dynamic.runtime_behavior_engine import RuntimeBehaviorEngine
from engines.dynamic.runtime_verification_engine import RuntimeVerificationEngine
from engines.dynamic.storage_engine import StorageEngine

from core.config import load_settings
from core.models import (
    AnalysisType,
    AuditSession,
    AutomationLevel,
    CheckStatus,
    Finding,
    Severity,
    ValidationStatus,
    VerificationStatus,
)
from core.rule_engine import load_workspace_rules
from core.security import (
    redact_sensitive_text,
    validate_device_serial,
    validate_output_path,
    validate_package_name,
    validate_safe_file_path,
)
from core.session import append_assessment_history, load_session, save_session
from core.test_cases import compute_workspace_coverage_matrix, get_central_test_case_library
from core.validation import classify_finding_lifecycle, update_finding_validation


class TestSecurityAndCore(unittest.TestCase):
    def test_package_and_serial_validation(self):
        self.assertEqual(validate_package_name("com.example.app"), "com.example.app")
        for bad in ("com.example;rm -rf /", "../bad", "singleword", ""):
            with self.assertRaises(ValueError):
                validate_package_name(bad)

        self.assertEqual(validate_device_serial("emulator-5554"), "emulator-5554")
        with self.assertRaises(ValueError):
            validate_device_serial("emulator;id")

    def test_path_traversal_and_file_validation(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            safe_out = validate_output_path(str(root / "report.json"), base_dir=str(root))
            self.assertTrue(str(safe_out).endswith("report.json"))
            with self.assertRaises(ValueError):
                validate_output_path(str(root.parent / "escape.json"), base_dir=str(root))

            apk_file = root / "sample.apk"
            apk_file.write_bytes(b"PK\x03\x04test")
            self.assertEqual(validate_safe_file_path(str(apk_file), allowed_extensions=[".apk"]), apk_file.resolve())
            with self.assertRaises(ValueError):
                validate_safe_file_path(str(apk_file), allowed_extensions=[".json"])

    def test_redaction(self):
        raw = "Authorization: Bearer abcdef1234567890 password=SuperSecret99 https://x.test/?token=tok12345"
        redacted = redact_sensitive_text(raw)
        self.assertNotIn("abcdef1234567890", redacted)
        self.assertNotIn("SuperSecret99", redacted)
        self.assertNotIn("tok12345", redacted)
        self.assertIn("[REDACTED]", redacted)

    def test_config_and_yaml_rules_and_coverage_matrix(self):
        settings = load_settings()
        self.assertIn("profiles", settings)
        rules = load_workspace_rules()
        self.assertGreaterEqual(len(rules), 20)

        library = get_central_test_case_library()
        self.assertGreaterEqual(len(library), 30)

        sample_findings = [
            Finding(
                check_id="AND-CRYP-01",
                title="Weak cipher",
                category="MASVS-CRYPTO",
                tab_index=3,
                severity=Severity.HIGH,
                status=CheckStatus.FAIL,
                description="DES used",
            ),
            Finding(
                check_id="BL-01",
                title="Price manipulation",
                category="Business Logic Testing",
                tab_index=10,
                severity=Severity.HIGH,
                status=CheckStatus.PENDING,
                automation_level=AutomationLevel.MANUAL,
                description="Logic test",
            ),
        ]
        matrix = compute_workspace_coverage_matrix(sample_findings)
        self.assertEqual(len(matrix), 13)
        crypto_row = next(r for r in matrix if r["tab_index"] == 3)
        self.assertEqual(crypto_row["fail_count"], 1)
        logic_row = next(r for r in matrix if r["tab_index"] == 10)
        self.assertEqual(logic_row["manual"]["findings"], 1)

    def test_validation_lifecycle_does_not_autoconfirm_static(self):
        static_fail = Finding(
            check_id="AND-CRYP-01",
            title="ECB",
            category="MASVS-CRYPTO",
            tab_index=3,
            severity=Severity.HIGH,
            status=CheckStatus.FAIL,
            analysis_type=AnalysisType.STATIC,
            verification_status=VerificationStatus.STATIC_ONLY,
            validation_status=ValidationStatus.CONFIRMED,
            description="Static match",
        )
        classified = classify_finding_lifecycle(static_fail)
        self.assertEqual(classified.validation_status, ValidationStatus.DETECTED)

        updated, count = update_finding_validation(
            [classified],
            check_id="AND-CRYP-01",
            new_status=ValidationStatus.CONFIRMED,
            analyst_note="Confirmed via runtime hook",
        )
        self.assertEqual(count, 1)
        self.assertEqual(updated[0].validation_status, ValidationStatus.CONFIRMED)
        self.assertIn("Confirmed via runtime hook", updated[0].metadata["analyst_validation_notes"])

    def test_session_persistence_and_history(self):
        with tempfile.TemporaryDirectory() as tmp:
            session_path = Path(tmp) / "session.json"
            hist_path = Path(tmp) / "history.json"
            session = AuditSession(
                session_id="TIR-TEST-1",
                target_apk="test.apk",
                package_name="com.test.app",
                version_name="1.0",
                timestamp="2026-12-05 18:00:00",
                findings=[],
            )
            save_session(session, str(session_path))
            loaded = load_session(str(session_path))
            self.assertEqual(loaded.package_name, "com.test.app")
            entries = append_assessment_history(str(hist_path), session)
            self.assertEqual(len(entries), 1)

    def test_version_flag_and_dynamic_engine_guards(self):
        res = subprocess.run([sys.executable, "app.py", "--version"], capture_output=True, text=True)
        self.assertEqual(res.returncode, 0)
        self.assertIn("TIR – Test, Inspection & Reporting – Version 1.0.0", res.stdout)

        bad_pkg = "com.example;id"
        for cls in (
            AgentNavigator,
            ComponentAuditEngine,
            IntentFuzzerEngine,
            NetworkRuntimeEngine,
            RootEnvironmentEngine,
            RootIsolationEngine,
            RuntimeBehaviorEngine,
            RuntimeVerificationEngine,
        ):
            with self.assertRaises(ValueError):
                cls(bad_pkg)
        with self.assertRaises(ValueError):
            StorageEngine(None, bad_pkg, "emulator-5554")


if __name__ == "__main__":
    unittest.main()
