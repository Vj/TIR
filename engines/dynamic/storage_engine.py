import re
from typing import List
from core.models import AnalysisType, Finding, Severity, CheckStatus
from core.security import redact_sensitive_text, validate_device_serial, validate_package_name


_SAFE_REL_FILE = re.compile(r"^[A-Za-z0-9_.\-/]+$")
_SENSITIVE_CONTENT_RE = re.compile(
    r"(password|token|secret|key|bearer|auth|ssn|flutter\.|refresh_token|payment_mode|phone_no|eyJ[A-Za-z0-9_-]{8,}\.)",
    re.IGNORECASE,
)


class StorageEngine:
    def __init__(self, adb_bridge, package_name: str, device_id: str, use_root: bool = False):
        self.adb = adb_bridge
        self.pkg = validate_package_name(package_name)
        self.dev = validate_device_serial(device_id)
        self.use_root = use_root

    def _sandbox_shell(self, inner_cmd: str) -> str:
        """Execute a sandbox read command via run-as, or su on authorized rooted test devices."""
        if self.use_root:
            out = self.adb.run_cmd(["-s", self.dev, "shell", "su", "-c", inner_cmd])
            if out and "not found" not in out.lower() and "permission denied" not in out.lower():
                return out
        return self.adb.run_cmd(["-s", self.dev, "shell", "run-as", self.pkg, "sh", "-c", inner_cmd])

    def execute_stor_01(self) -> List[Finding]:
        """AND-STOR-01: Plaintext data in SharedPreferences (including FlutterSharedPreferences.xml)."""
        findings: List[Finding] = []
        files = self._sandbox_shell(f"ls /data/data/{self.pkg}/shared_prefs/ 2>/dev/null").splitlines()

        for pref_file in files:
            pref_file = pref_file.strip()
            if not pref_file.endswith(".xml") or not _SAFE_REL_FILE.fullmatch(pref_file):
                continue

            content = self._sandbox_shell(f"cat /data/data/{self.pkg}/shared_prefs/{pref_file} 2>/dev/null")
            if "EncryptedSharedPreferences" in content:
                continue

            for line in content.splitlines():
                if _SENSITIVE_CONTENT_RE.search(line):
                    findings.append(Finding(
                        check_id="AND-STOR-01",
                        title=f"Sensitive Plaintext Key in {pref_file}",
                        category="MASVS-STORAGE",
                        tab_index=2,
                        severity=Severity.HIGH,
                        status=CheckStatus.FAIL,
                        analysis_type=AnalysisType.DYNAMIC,
                        affected_component=f"/data/data/{self.pkg}/shared_prefs/{pref_file}",
                        description="Plaintext credential/token pattern detected in SharedPreferences XML.",
                        evidence=redact_sensitive_text(line.strip()[:240]),
                        remediation="Use AndroidKeyStore-backed encrypted preferences/storage rather than plaintext SharedPreferences.",
                    ))
                    break
        return findings

    def execute_stor_02(self) -> List[Finding]:
        """AND-STOR-02 / DYN-035: SQLite / Room Unencrypted Storage Check."""
        findings: List[Finding] = []
        db_files = self._sandbox_shell(f"ls /data/data/{self.pkg}/databases/ 2>/dev/null").splitlines()

        for db_file in db_files:
            db_file = db_file.strip()
            if not db_file.endswith((".db", ".sqlite")) or not _SAFE_REL_FILE.fullmatch(db_file):
                continue
            header = self._sandbox_shell(f"head -c 16 /data/data/{self.pkg}/databases/{db_file} 2>/dev/null")
            if "SQLite format 3" in header:
                findings.append(Finding(
                    check_id="DYN-035",
                    title=f"Unencrypted SQLite Database on Disk: {db_file}",
                    category="MASVS-STORAGE",
                    tab_index=2,
                    severity=Severity.MEDIUM,
                    status=CheckStatus.NEEDS_REVIEW,
                    analysis_type=AnalysisType.DYNAMIC,
                    description=f"Database file '{db_file}' is a standard unencrypted SQLite file.",
                    evidence=f"Header: {header}",
                    affected_component=f"/data/data/{self.pkg}/databases/{db_file}",
                    remediation="Encrypt local database files using SQLCipher or Android Room encryption wrappers.",
                ))
        return findings

    def execute_stor_03_cache_and_files(self) -> List[Finding]:
        """Inspect cache/http-cache and files/*.json (e.g., PersistedInstallation, HTTP responses) for tokens/PII."""
        findings: List[Finding] = []
        candidates = self._sandbox_shell(
            f"find /data/data/{self.pkg}/cache /data/data/{self.pkg}/files -maxdepth 3 -type f 2>/dev/null | head -n 60"
        ).splitlines()

        for rel_path in candidates:
            path = rel_path.strip()
            if not path or not _SAFE_REL_FILE.fullmatch(path) or not path.startswith(f"/data/data/{self.pkg}/"):
                continue
            if not (
                "http-cache" in path
                or path.endswith((".json", ".xml", ".txt", ".1", ".0"))
            ):
                continue
            snippet = self._sandbox_shell(f"head -c 4096 {path} 2>/dev/null")
            if snippet and _SENSITIVE_CONTENT_RE.search(snippet):
                findings.append(Finding(
                    check_id="AND-STOR-02",
                    title=f"Sensitive Token or PII Persisted in App Cache/Files: {path.split('/')[-1]}",
                    category="MASVS-STORAGE",
                    tab_index=2,
                    severity=Severity.HIGH,
                    status=CheckStatus.FAIL,
                    analysis_type=AnalysisType.DYNAMIC,
                    affected_component=path,
                    cwe_id="CWE-524",
                    description="Tokens, HTTP response payloads, or personal data were found persisted in app cache or files directories.",
                    evidence=redact_sensitive_text(snippet[:260]),
                    remediation="Disable HTTP disk caching for authenticated endpoints (Cache-Control: no-store) and encrypt persisted files.",
                ))
        return findings

    def execute_stor_08(self, apk_manifest_xml: str) -> Finding:
        """AND-STOR-08: Screen Caching via FLAG_SECURE Check."""
        has_flag_secure = "FLAG_SECURE" in apk_manifest_xml or "setFlags(8192" in apk_manifest_xml

        if not has_flag_secure:
            return Finding(
                check_id="AND-STOR-08",
                title="Application Window Does Not Set FLAG_SECURE",
                category="MASVS-STORAGE",
                tab_index=2,
                severity=Severity.LOW,
                status=CheckStatus.NEEDS_REVIEW,
                description="FLAG_SECURE was not detected in bytecode or configurations. Application switcher snapshots may cache sensitive screens.",
                evidence="No FLAG_SECURE usage found across primary activities.",
                remediation="Add window.setFlags(WindowManager.LayoutParams.FLAG_SECURE, WindowManager.LayoutParams.FLAG_SECURE) in activities handling sensitive data.",
            )
        return Finding(
            check_id="AND-STOR-08",
            title="Application Restricts Screen Caching",
            category="MASVS-STORAGE",
            tab_index=2,
            severity=Severity.INFO,
            status=CheckStatus.PASS,
            description="FLAG_SECURE reference detected.",
            remediation=None,
        )
