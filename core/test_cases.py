"""Central Test Case Library and 13-workspace Automation Coverage Matrix."""
from typing import Any, Dict, Iterable, List
from core.models import AnalysisType, AutomationLevel, CheckStatus, Finding
from core.rule_engine import load_workspace_rules


WORKSPACES: Dict[int, Dict[str, str]] = {
    1: {"name": "Information Gathering and Static Setup", "masvs": "MASVS-GENERAL"},
    2: {"name": "MASVS-Storage", "masvs": "MASVS-STORAGE"},
    3: {"name": "MASVS-Crypto", "masvs": "MASVS-CRYPTO"},
    4: {"name": "MASVS-Auth", "masvs": "MASVS-AUTH"},
    5: {"name": "MASVS-Network", "masvs": "MASVS-NETWORK"},
    6: {"name": "MASVS-Platform", "masvs": "MASVS-PLATFORM"},
    7: {"name": "MASVS-Code", "masvs": "MASVS-CODE"},
    8: {"name": "MASVS-Resilience", "masvs": "MASVS-RESILIENCE"},
    9: {"name": "MASVS-Privacy", "masvs": "MASVS-PRIVACY"},
    10: {"name": "Business Logic Testing", "masvs": "MASVS-BUSINESS-LOGIC"},
    11: {"name": "Backend API and Server-side Testing", "masvs": "MASVS-API"},
    12: {"name": "Supply Chain and Third-party SDKs", "masvs": "MASVS-SUPPLY-CHAIN"},
    13: {"name": "Logging, Crash Reporting and Alerting", "masvs": "MASVS-LOGGING"},
}


_EXTENDED_TEST_CASES: List[Dict[str, Any]] = [
    {
        "test_case_id": "TC-01-INTAKE",
        "tab_index": 1,
        "category": WORKSPACES[1]["name"],
        "masvs_control": "MASVS-CODE-4",
        "objective": "Verify APK/Split-APK/AAB integrity hashes (SHA-256/SHA-512), signing schemes (v1-v4), and attack-surface inventory.",
        "prerequisites": "Target APK, Split APK set, or AAB package.",
        "classification": "Static",
        "automation_level": AutomationLevel.AUTOMATED.value,
        "execution_method": "IntakeEngine + APKMetadataExtractor + ReconEngine",
        "expected_result": "Complete package identity, signing certificate chain, and component inventory captured prior to scan.",
        "remediation_guidance": "Sign production APKs with v2/v3 schemes and strip debug artifacts.",
        "check_ids": ["AND-RECON-01", "AND-RECON-02", "STA-035", "TIR-INTAKE-01"],
    },
    {
        "test_case_id": "TC-02-STORAGE",
        "tab_index": 2,
        "category": WORKSPACES[2]["name"],
        "masvs_control": "MASVS-STORAGE-1",
        "objective": "Identify plaintext SharedPreferences, unencrypted SQLite/Room/DataStore, backup exposure, clipboard, and FLAG_SECURE gaps.",
        "prerequisites": "APK package; authorized test device with run-as/debuggable build for dynamic sandbox diffing.",
        "classification": "Static + Dynamic",
        "automation_level": AutomationLevel.ASSISTED.value,
        "execution_method": "ComponentBackupEngine + ModernAndroidAnalysisEngine + StorageEngine + RuntimeCoverageEngine",
        "expected_result": "Sensitive tokens are encrypted via AndroidKeyStore; backup/data extraction rules exclude sensitive data.",
        "remediation_guidance": "Use EncryptedSharedPreferences / SQLCipher and configure data_extraction_rules.xml.",
        "check_ids": ["AND-STOR-01", "DYN-035", "AND-STOR-05", "AND-STOR-08", "TIR-STORE-DATASTORE", "TIR-STORE-SHAREDPREFS", "STA-DEX-STORAGE"],
    },
    {
        "test_case_id": "TC-03-CRYPTO",
        "tab_index": 3,
        "category": WORKSPACES[3]["name"],
        "masvs_control": "MASVS-CRYPTO-1",
        "objective": "Detect broken ciphers (DES/3DES/RC4/ECB), weak hashes (MD5/SHA-1), static IVs, predictable PRNG, weak KDF/RSA, and Keystore misuse.",
        "prerequisites": "Target APK DEX bytecode and optional Frida runtime hooks.",
        "classification": "Static + Dynamic",
        "automation_level": AutomationLevel.AUTOMATED.value,
        "execution_method": "CryptoAuthEngine + DexAnalyzer + FridaTLSObserver",
        "expected_result": "Authenticated encryption (AES-GCM/ChaCha20-Poly1305) with SecureRandom and hardware-backed AndroidKeyStore.",
        "remediation_guidance": "Migrate to AES/GCM/NoPadding, random IVs, SecureRandom, and PBKDF2/Argon2 with strong iterations.",
        "check_ids": ["AND-CRYP-01", "AND-CRYP-02", "STA-023", "STA-DEX-CRYPTO"],
    },
    {
        "test_case_id": "TC-04-AUTH",
        "tab_index": 4,
        "category": WORKSPACES[4]["name"],
        "masvs_control": "MASVS-AUTH-1",
        "objective": "Validate biometric CryptoObject binding, token/session handling, logout invalidation, and multi-account authentication checks.",
        "prerequisites": "Target APK and authorized test accounts for dynamic/API auth validation.",
        "classification": "Static + Dynamic",
        "automation_level": AutomationLevel.ASSISTED.value,
        "execution_method": "CryptoAuthEngine + DexAnalyzer + APISecurityEngine",
        "expected_result": "BiometricPrompt uses CryptoObject; server enforces token expiry, logout revocation, and lockout.",
        "remediation_guidance": "Bind BiometricPrompt to Keystore CryptoObject and enforce server-side session revocation.",
        "check_ids": ["AND-AUTH-03", "STA-DEX-AUTH", "API-AUTH-01"],
    },
    {
        "test_case_id": "TC-05-NETWORK",
        "tab_index": 5,
        "category": WORKSPACES[5]["name"],
        "masvs_control": "MASVS-NETWORK-1",
        "objective": "Verify Network Security Config, cleartext restrictions, TrustManager/HostnameVerifier validation, pinning, and proxy traffic.",
        "prerequisites": "Target APK; analyst-managed proxy JSONL or Frida attach session for dynamic checks.",
        "classification": "Static + Dynamic",
        "automation_level": AutomationLevel.ASSISTED.value,
        "execution_method": "NetworkPlatformEngine + AdvancedNetworkEngine + NetworkCaptureEngine + FridaTLSObserver",
        "expected_result": "Cleartext disabled, valid TLS verification, no permissive TrustManagers/HostnameVerifiers.",
        "remediation_guidance": "Set cleartextTrafficPermitted=false and use platform default TrustManager with valid pinning.",
        "check_ids": ["AND-NETW-01", "AND-NETW-02", "AND-NETW-03", "STA-026", "TIR-NETWORK-CLEARTEXT", "TIR-FRIDA-TLS-HOOKS"],
    },
    {
        "test_case_id": "TC-06-PLATFORM",
        "tab_index": 6,
        "category": WORKSPACES[6]["name"],
        "masvs_control": "MASVS-PLATFORM-1, MASVS-PLATFORM-3",
        "objective": "Audit exported components, Intent/Deep Link handling, FileProvider paths, Task Hijacking, PendingIntent mutability, and WebViews.",
        "prerequisites": "APK manifest/DEX and connected ADB device for controlled IPC/deep-link probes.",
        "classification": "Static + Dynamic",
        "automation_level": AutomationLevel.AUTOMATED.value,
        "execution_method": "ManifestAuditEngine + ComponentBackupEngine + NetworkPlatformEngine + ComponentAuditEngine + DeepLinkRuntimeEngine",
        "expected_result": "Non-public components set exported=false or signature permissions; WebViews disable file access; PendingIntents use FLAG_IMMUTABLE.",
        "remediation_guidance": "Restrict exported components, set taskAffinity='', harden FileProvider paths, and validate incoming Intents.",
        "check_ids": ["AND-PLAT-03", "AND-PLAT-04", "AND-PLAT-08", "TIR-DEEPLINK", "TIR-PENDINGINTENT", "STA-MANIFEST-TASK", "STA-MANIFEST-FILEPROVIDER"],
    },
    {
        "test_case_id": "TC-07-CODE",
        "tab_index": 7,
        "category": WORKSPACES[7]["name"],
        "masvs_control": "MASVS-CODE-4",
        "objective": "Inspect debuggable flags, native ELF hardening (PIE, NX, Canary, RELRO, RPATH), unsafe C imports with context, JNI, and Zip Slip.",
        "prerequisites": "APK archive containing DEX and native .so libraries.",
        "classification": "Static + Dynamic",
        "automation_level": AutomationLevel.AUTOMATED.value,
        "execution_method": "CodeResilienceEngine + ModernAndroidAnalysisEngine + DexAnalyzer + ShellTestEngine",
        "expected_result": "Release APK is non-debuggable; .so binaries compile with NX, PIE, full RELRO, stack canaries, and no RPATH.",
        "remediation_guidance": "Harden NDK build flags (-fstack-protector-strong, -D_FORTIFY_SOURCE=2, -Wl,-z,relro,-z,now) and validate archive entries.",
        "check_ids": ["AND-CODE-02", "AND-CODE-05", "TIR-NATIVE-HARDENING", "DYN-SHELL-002", "STA-DEX-DESERIALIZATION", "STA-DEX-FILEOPS"],
    },
    {
        "test_case_id": "TC-08-RESILIENCE",
        "tab_index": 8,
        "category": WORKSPACES[8]["name"],
        "masvs_control": "MASVS-RESILIENCE-1",
        "objective": "Evaluate root, emulator, debugger (TracerPid), hooking, and tamper detection mechanisms statically and at runtime.",
        "prerequisites": "Target APK and authorized test device/emulator.",
        "classification": "Static + Dynamic",
        "automation_level": AutomationLevel.ASSISTED.value,
        "execution_method": "CodeResilienceEngine + RootIsolationEngine + ShellTestEngine + RuntimeInspectionEngine",
        "expected_result": "Resilience posture and runtime response to TracerPid/root/emulator conditions accurately observed.",
        "remediation_guidance": "Implement defense-in-depth integrity/anti-tamper checks appropriate to threat model.",
        "check_ids": ["AND-RESL-01", "AND-RESL-02", "AND-RESL-03", "AND-RESL-05", "ROT-021", "ROT-022", "DYN-SHELL-001"],
    },
    {
        "test_case_id": "TC-09-PRIVACY",
        "tab_index": 9,
        "category": WORKSPACES[9]["name"],
        "masvs_control": "MASVS-PRIVACY-1",
        "objective": "Review dangerous permissions, hardware identifier access (IMEI/ANDROID_ID/MAC), Advertising ID, trackers, and consent controls.",
        "prerequisites": "Target APK manifest and DEX bytecode.",
        "classification": "Static",
        "automation_level": AutomationLevel.ASSISTED.value,
        "execution_method": "PrivacyEngine + DexAnalyzer + PermissionAnalyzer",
        "expected_result": "Least-privilege permissions, no non-resettable hardware ID fingerprinting, transparent consent handling.",
        "remediation_guidance": "Remove unneeded permissions and migrate from hardware identifiers to scoped app/advertising IDs.",
        "check_ids": ["AND-PRIV-01", "STA-DEX-PRIVACY"],
    },
    {
        "test_case_id": "TC-10-LOGIC",
        "tab_index": 10,
        "category": WORKSPACES[10]["name"],
        "masvs_control": "MASVS-BUSINESS-LOGIC",
        "objective": "Execute structured business logic tests (price/quantity, coupon, replay, workflow bypass, approval, multi-account ownership) using approved test accounts.",
        "prerequisites": "Authorized test environment, non-production test accounts, and test case inputs.",
        "classification": "Dynamic / Manual",
        "automation_level": AutomationLevel.MANUAL.value,
        "execution_method": "BusinessLogicEngine + BusinessLogicRecorder",
        "expected_result": "Server enforces workflow state, pricing, transaction idempotency, and authorization invariants.",
        "remediation_guidance": "Enforce authoritative server-side state machines, pricing, and per-object authorization checks.",
        "check_ids": ["BL-01", "BL-02", "BL-03", "BL-04", "BL-05", "BL-06", "BL-07", "BL-08", "BL-09", "BL-10", "BL-11", "BL-12", "BL-13", "BL-14", "BL-15"],
    },
    {
        "test_case_id": "TC-11-API",
        "tab_index": 11,
        "category": WORKSPACES[11]["name"],
        "masvs_control": "MASVS-API",
        "objective": "Discover API endpoints, import OpenAPI/Swagger, check JWTs/GraphQL, and execute authorized multi-account BOLA/BFLA/CORS/rate-limit tests.",
        "prerequisites": "OpenAPI spec or discovered URLs; explicit test-account credentials for authorized differential checks.",
        "classification": "Static + Dynamic",
        "automation_level": AutomationLevel.ASSISTED.value,
        "execution_method": "SupplyChainLoggingEngine + APISecurityEngine",
        "expected_result": "No token leaks in query strings, secure JWT validation, and strict object/function-level access enforcement.",
        "remediation_guidance": "Enforce per-object and per-function authorization server-side and reject weak JWT algorithms.",
        "check_ids": ["AND-API-01", "AND-API-05", "API-JWT-01", "API-BOLA-01", "API-BFLA-01", "API-CORS-01", "API-GRAPHQL-01"],
    },
    {
        "test_case_id": "TC-12-SUPPLY",
        "tab_index": 12,
        "category": WORKSPACES[12]["name"],
        "masvs_control": "MASVS-CODE-3",
        "objective": "Generate CycloneDX/SPDX SBOMs, identify SDK versions/licenses/trackers, and flag known vulnerable dependency versions conservatively.",
        "prerequisites": "APK archive with Maven metadata, DEX classes, and native libraries.",
        "classification": "Static",
        "automation_level": AutomationLevel.AUTOMATED.value,
        "execution_method": "SupplyChainEngine + SupplyChainLoggingEngine + SDKVulnerabilityAnalyzer + ModernAndroidAnalysisEngine",
        "expected_result": "Complete SBOM exported with vulnerability database timestamp and conservative dependency risk notes.",
        "remediation_guidance": "Upgrade outdated/vulnerable SDKs and verify exact versions against authoritative build manifests.",
        "check_ids": ["AND-SCSI-01", "STA-032", "TIR-DEPENDENCY-SBOM", "STA-SUPPLY-CVE"],
    },
    {
        "test_case_id": "TC-13-LOGGING",
        "tab_index": 13,
        "category": WORKSPACES[13]["name"],
        "masvs_control": "MASVS-STORAGE-2",
        "objective": "Detect unstripped debug logs, sensitive exception/crash telemetry, PII logging, and live Logcat token/credential leakage with redaction.",
        "prerequisites": "APK DEX bytecode and connected ADB device for runtime Logcat monitoring.",
        "classification": "Static + Dynamic",
        "automation_level": AutomationLevel.AUTOMATED.value,
        "execution_method": "SupplyChainLoggingEngine + DexAnalyzer + LogcatWatcher",
        "expected_result": "Debug logging stripped in release builds; no credentials, PII, or tokens written to Logcat or crash dumps.",
        "remediation_guidance": "Strip Log.d/Log.v via R8/ProGuard and redact sensitive fields prior to crash/analytics reporting.",
        "check_ids": ["AND-LOGM-03", "STA-DEX-LOGGING", "DYN-LOG-01"],
    },
]


def get_central_test_case_library() -> List[Dict[str, Any]]:
    """Return the unified test-case library combining YAML workspace rules and extended test cases."""
    yaml_rules = load_workspace_rules()
    library: List[Dict[str, Any]] = list(_EXTENDED_TEST_CASES)
    for rule in yaml_rules:
        mode = str(rule.get("execution_mode", "Manual"))
        auto_level = (
            AutomationLevel.AUTOMATED.value
            if "Automated" in mode
            else AutomationLevel.ASSISTED.value
            if "Hybrid" in mode or "Guided" in mode
            else AutomationLevel.MANUAL.value
        )
        library.append({
            "test_case_id": rule["id"],
            "tab_index": rule.get("tab_index") or 1,
            "category": rule.get("category", "General"),
            "masvs_control": WORKSPACES.get(rule.get("tab_index") or 1, {}).get("masvs", "MASVS"),
            "objective": rule.get("description") or rule.get("name"),
            "prerequisites": "Target APK" if "Static" in mode else "Authorized test device/environment",
            "classification": mode,
            "automation_level": auto_level,
            "execution_method": rule.get("check_type") or "Analyst / Engine",
            "expected_result": "Control verified without security weakness.",
            "remediation_guidance": "Apply MASVS remediation guidance for " + rule["id"],
            "check_ids": [rule["id"]],
        })
    return library


def compute_workspace_coverage_matrix(findings: Iterable[Finding]) -> List[Dict[str, Any]]:
    """Compute per-workspace Automated / Assisted / Manual coverage indicators and finding totals."""
    findings_list = list(findings)
    library = get_central_test_case_library()
    matrix: List[Dict[str, Any]] = []

    for tab_idx, meta in sorted(WORKSPACES.items()):
        tab_findings = [f for f in findings_list if f.tab_index == tab_idx]
        tab_cases = [tc for tc in library if tc.get("tab_index") == tab_idx]

        auto_cases = [tc for tc in tab_cases if tc["automation_level"] == AutomationLevel.AUTOMATED.value]
        assisted_cases = [tc for tc in tab_cases if tc["automation_level"] == AutomationLevel.ASSISTED.value]
        manual_cases = [tc for tc in tab_cases if tc["automation_level"] == AutomationLevel.MANUAL.value]

        executed_ids = {f.check_id for f in tab_findings}
        auto_executed = sum(1 for tc in auto_cases if any(cid in executed_ids for cid in tc.get("check_ids", [])))
        assisted_executed = sum(1 for tc in assisted_cases if any(cid in executed_ids for cid in tc.get("check_ids", [])))
        manual_executed = sum(1 for tc in manual_cases if any(cid in executed_ids for cid in tc.get("check_ids", [])))

        fail_count = sum(1 for f in tab_findings if f.status == CheckStatus.FAIL)
        review_count = sum(1 for f in tab_findings if f.status == CheckStatus.NEEDS_REVIEW)
        pass_count = sum(1 for f in tab_findings if f.status == CheckStatus.PASS)

        matrix.append({
            "tab_index": tab_idx,
            "workspace": meta["name"],
            "masvs": meta["masvs"],
            "findings_total": len(tab_findings),
            "fail_count": fail_count,
            "needs_review_count": review_count,
            "pass_count": pass_count,
            "automated": {
                "executed": auto_executed,
                "defined": len(auto_cases),
                "findings": sum(
                    1 for f in tab_findings
                    if getattr(f, "automation_level", AutomationLevel.AUTOMATED) == AutomationLevel.AUTOMATED
                    and f.analysis_type in (AnalysisType.STATIC, AnalysisType.DYNAMIC, AnalysisType.HYBRID)
                ),
            },
            "assisted": {
                "executed": assisted_executed,
                "defined": len(assisted_cases),
                "findings": sum(
                    1 for f in tab_findings
                    if getattr(f, "automation_level", AutomationLevel.AUTOMATED) == AutomationLevel.ASSISTED
                    or f.status == CheckStatus.NEEDS_REVIEW
                ),
            },
            "manual": {
                "executed": manual_executed,
                "defined": len(manual_cases),
                "findings": sum(
                    1 for f in tab_findings
                    if getattr(f, "automation_level", AutomationLevel.AUTOMATED) == AutomationLevel.MANUAL
                ),
            },
        })
    return matrix
