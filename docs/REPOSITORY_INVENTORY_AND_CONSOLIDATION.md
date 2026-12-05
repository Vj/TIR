# TIR Version 1.0.0 – Master Repository Inventory & Consolidation Decision Register

**Release Baseline:** `TIR – Test, Inspection & Reporting – Version 1.0.0`

## 1. File Consolidation Summary
- **RETAIN**: Core production modules with clear single responsibilities.
- **REFACTOR**: Existing modules hardened or upgraded in-place without losing any functionality (e.g., `app.py`, `core/models.py`, `core/orchestrator.py`, `engines/dynamic/*` input validation, `engines/static/code_resilience_engine.py`, `engines/static/advanced_static_engine.py`, `aai_bridge.py`, `aai_agent.py`).
- **REPLACE**: Previously empty 0-byte stub placeholders replaced with full production implementations (`config/settings.yaml`, `core/rule_engine.py`, `core/session.py`, `engines/static/dex_analyzer.py`, `reporting/generator.py`).
- **ARCHIVE**: Historical/obsolete development templates, empty unused stubs, and old sample dev reports moved out of active production paths into `archive/` (preserving Git and file history without deletion).

---

## 2. Master Inventory & Consolidation Decision Register

| Path | Category / Phase | Current Functionality | Actively Used | Decision | Remarks / Preservation Notes |
|---|---|---|---|---|---|
| `app.py` | CLI Entrypoint | Unified CLI (`--version`, `scan`, `dynamic`, `batch`, `sbom`, `api-test`, `logic-template`, `logic-eval`, `validate`, `coverage`) | Yes | **REFACTOR** | Standardized v1.0.0 banner; preserved `scan` and `dynamic` flags; added CI/SBOM/API/Logic commands |
| `aai_agent.py` | Advisory AI | Optional Ollama assistant for evidence explanation & triage | Yes (optional) | **REFACTOR** | Made `ollama` import optional for offline operation; enforced evidence-only grounding |
| `aai_bridge.py` | Advisory AI | `TIRToolbox` unifying static, dynamic, SBOM, API, and coverage calls | Yes | **REFACTOR** | Removed duplicate `record_finding_with_evidence`; synced new engines |
| `config/settings.yaml` | Configuration | Profiles (`quick`, `standard`, `deep`, `regulatory`), size/timeout limits, v1.0.0 metadata | Yes | **REPLACE** | Populated previously 0-byte stub |
| `core/config.py` | Configuration | Canonical `VERSION = "1.0.0"`, `VERSION_BANNER`, and YAML loader | Yes | **RETAIN** | Authoritative version source |
| `core/models.py` | Core Schemas | `Finding`, `AuditSession`, `Severity`, `CheckStatus`, `ValidationStatus`, `AutomationLevel` | Yes | **REFACTOR** | Backward-compatible field additions; standardized `v1.0.0` |
| `core/orchestrator.py` | Orchestration | Static analysis pipeline across 13 workspaces + OWASP/regulatory/lifecycle enrichment | Yes | **REFACTOR** | Wired `ManifestAuditEngine`, `DexAnalyzer`, `SupplyChainEngine`, `IntakeEngine`, Jinja2 autoescape |
| `core/correlation.py` | Correlation | Conservative static-to-dynamic finding correlation | Yes | **RETAIN** | Preserved as-is |
| `core/logic_evaluator.py` | Business Logic | `BusinessLogicRecorder` for Tab 10 findings | Yes | **RETAIN** | Integrated with `BusinessLogicEngine` |
| `core/regulatory.py` | Regulatory | RBI / SEBI / NPCI catalog loader and readiness summary | Yes | **RETAIN** | Preserved as-is |
| `core/rule_engine.py` | Rules | Loads declarative `rules/*/rules.yaml` definitions | Yes | **REPLACE** | Populated previously 0-byte stub |
| `core/security.py` | Self-Security | Input validation, path traversal guard, redaction, `shell=False` command runner | Yes | **RETAIN** | Centralized security controls |
| `core/session.py` | Session State | `AuditSession` save/load and assessment history logging | Yes | **REPLACE** | Populated previously 0-byte stub |
| `core/standards.py` | Standards | OWASP MASVS/MASTG v2 catalog enrichment | Yes | **RETAIN** | Preserved as-is |
| `core/test_cases.py` | Test Library | Central test-case catalog & Automated/Assisted/Manual workspace matrix | Yes | **RETAIN** | Powers coverage reports & CLI |
| `core/validation.py` | Validation | Conservative finding validation lifecycle transitions | Yes | **RETAIN** | Prevents static auto-confirmation |
| `engines/static/intake_engine.py` | Static Intake | APK, Split APK (`.apks`/`.xapk`/dir), AAB (`bundletool`/fallback) & attack surface inventory | Yes | **RETAIN** | Pre-assessment inventory |
| `engines/static/metadata_extractor.py` | Static Intake | SHA-256/SHA-512 hashing, X.509 cert parsing, in-process v1–v4 signing scheme detection | Yes | **REFACTOR** | Added SHA-512 and v2/v3/v4 signing block checks |
| `engines/static/manifest_audit_engine.py` | Static SAST | Task Hijacking, FileProvider paths, custom perms, `usesCleartextTraffic`, backup rules, layout keyboard caching | Yes | **RETAIN** | Complements `ComponentBackupEngine` |
| `engines/static/dex_analyzer.py` | Static SAST | Context-aware DEX checks (crypto, Keystore, auth session, deserialization, Zip Slip, privacy, logging) | Yes | **REPLACE** | Populated previously 0-byte stub |
| `engines/static/code_resilience_engine.py` | Static/Native | ELF hardening (Canary/PIE/NX/RELRO/RPATH), JNI, context-required unsafe C imports, resilience markers | Yes | **REFACTOR** | Fixed `AND-CODE-05` to `Needs Review`; emitted PIE/NX/RELRO/RPATH & JNI |
| `engines/static/modern_android_engine.py` | Static SAST | DataStore/EncryptedSharedPreferences, ELF program headers, PendingIntent, DeepLinks, Androguard reachability | Yes | **RETAIN** | Preserved as-is |
| `engines/static/network_platform_engine.py` | Static Net/Plat | Network Security Config, TrustManager, WebView, ContentProvider checks | Yes | **RETAIN** | Preserved as-is |
| `engines/static/network_advanced_engine.py` | Static Network | User CA trust, `<debug-overrides>`, domain cleartext, `<pin-set>` expiration & backup pins | Yes | **REFACTOR** | Refined `<debug-overrides>` severity & backup pin check |
| `engines/static/supply_chain_engine.py` | Supply Chain | CycloneDX 1.5, SPDX 2.3, offline CVE catalog + optional OSV.dev lookup, tracker inventory | Yes | **RETAIN** | Consolidated SBOM & conservative CVE risk |
| `engines/static/advanced_static_engine.py` | Static SAST | Runs `SQLiHeuristicAnalyzer`, `Batch1StaticEngine`, `DeepLinkSecurityAnalyzer`, `SDKVulnerabilityAnalyzer`, `STA-*` | Yes | **REFACTOR** | Removed duplicate calls to DeepLink & SDK analyzers |
| `engines/static/axml_parser.py`, `recon_engine.py`, `crypto_auth_engine.py`, `privacy_engine.py`, `supply_logging_engine.py`, `asset_file_engine.py`, `component_backup_engine.py`, `obfuscation_engine.py`, `advanced_threat_engine.py`, `permission_engine.py`, `indian_regulatory_engine.py`, `rules/*.py` | Static SAST | Existing Tab 01–13 static analyzers and `STA-*` rules | Yes | **RETAIN** | All preserved intact |
| `engines/dynamic/*` | Dynamic Runtime | `adb_client`, `shell_test_engine`, `runtime_inspection_engine`, `device_matrix`, `runtime_coverage_engine`, `frida_tls_observer`, `network_capture_engine`, `deeplink_runtime_engine`, `indian_regulatory_runtime`, `storage_engine`, `root_environment_engine`, `root_isolation_engine`, `runtime_behavior_engine`, `runtime_verification_engine`, `component_audit_engine`, `component_invoker`, `intent_fuzzer_engine`, `logcat_watcher`, `network_runtime_engine`, `agent_navigator` | Yes | **REFACTOR** | Hardened `package_name` & `device_id` validation across all engines |
| `engines/api/api_security_engine.py` | API Security | OpenAPI/Swagger, JWT, GraphQL, CORS, OAuth2, Mass Assignment, Upload, BOLA/BFLA, Rate Limit | Yes | **RETAIN** | Authorized differential testing |
| `engines/logic/business_logic_engine.py` | Business Logic | 15 structured business logic templates (`BL-01`–`BL-15`) & evaluator | Yes | **RETAIN** | Tab 10 workflow engine |
| `reporting/exporters.py`, `reporting/generator.py`, `reporting/runtime_metadata.py`, `reporting/templates/report_base.html` | Reporting | HTML (autoescaped), PDF (WeasyPrint), JSON, SARIF 2.1.0, CSV, baseline diff, coverage matrix, history | Yes | **REFACTOR** | Standardized v1.0.0; fixed Windows CSV newlines |
| `rules/01_setup`..`13_logs`, `scripts/dynamic/*`, `standards/*.json` | Rules & Scripts | YAML rule catalogs, read-only ADB shell scripts, Frida observers, `mitm_export.py`, OWASP/regulatory JSON | Yes | **RETAIN** | Preserved intact |
| `engines/static/cert_verifier.py`, `reporting/templates/base.html`, `reporting/templates/tab_section.html`, `reporting/templates/report_base-void.html`, `combined_report.html`, `dynamic_report.html`, `report.html`, `unified_audit_report.html` | Legacy / Dev | Empty 0-byte placeholder stubs, voided template draft, and pre-release sample HTML outputs | No | **ARCHIVE** | Moved cleanly to `archive/` without permanent deletion |
