# TIR Version 1.0.0 – Regression Test Report

**Release Under Test:** `TIR – Test, Inspection & Reporting – Version 1.0.0`  
**Python Environment:** `.\venv\Scripts\python.exe` (Python 3.14.7, Windows)  
**Test Execution Date:** 2026-12-05

## 1. Automated Unit & Integration Regression Suite (`unittest`)
Command executed after final consolidation and hardening edits:
```sh
.\venv\Scripts\python.exe -m unittest discover -s tests -v
```
- **Total Executed:** 19
- **Passed:** 19
- **Failed:** 0
- **Skipped:** 0

| Test Module | Test Case | Scope | Result |
|---|---|---|---|
| `test_security_and_core.py` | `test_package_and_serial_validation` | Package/serial regex rejection of shell metacharacters | PASS |
| `test_security_and_core.py` | `test_path_traversal_and_file_validation` | `validate_output_path` & extension enforcement | PASS |
| `test_security_and_core.py` | `test_redaction` | Bearer, password, and query token redaction | PASS |
| `test_security_and_core.py` | `test_config_and_yaml_rules_and_coverage_matrix` | Settings loader, YAML rules, 13-workspace coverage matrix | PASS |
| `test_security_and_core.py` | `test_validation_lifecycle_does_not_autoconfirm_static` | Static findings kept `Detected` until validated | PASS |
| `test_security_and_core.py` | `test_session_persistence_and_history` | Session JSON save/load and assessment history append | PASS |
| `test_security_and_core.py` | `test_version_flag_and_dynamic_engine_guards` | `--version` output & dynamic engine injection guards | PASS |
| `test_static_and_sbom.py` | `test_intake_split_bundle_and_aab` | `.apks` split bundle, `.aab`, SHA-256/512, v1 signing | PASS |
| `test_static_and_sbom.py` | `test_manifest_audit_positive_and_negative` | Cleartext, backup, Task Hijacking, `normal` perm, FileProvider | PASS |
| `test_static_and_sbom.py` | `test_dex_analyzer_positive_and_negative` | MD5, static IV, RSA PKCS1, ObjectInputStream, Zip Slip, Clipboard, SSL proceed, HW ID, Log | PASS |
| `test_static_and_sbom.py` | `test_code_resilience_unsafe_imports_not_confirmed_fail` | ELF RPATH/JNI & `AND-CODE-05` `Needs Review` classification | PASS |
| `test_static_and_sbom.py` | `test_supply_chain_sbom_and_cve_conservative` | CycloneDX 1.5, SPDX 2.3, offline + mocked OSV CVE risk | PASS |
| `test_static_and_sbom.py` | `test_network_security_xml_debug_overrides_and_backup_pin` | `<debug-overrides>`, pin expiry, backup `<pin>` count | PASS |
| `test_static_and_sbom.py` | `test_layout_keyboard_caching_and_dex_keystore_session` | Layout `EditText` keyboard caching, Keystore & session prefs | PASS |
| `test_api_logic_reporting_cli.py` | `test_openapi_and_jwt_and_controlled_bola_bfla` | OpenAPI, OAuth2, mass assignment, upload, JWT, live mock BOLA/BFLA/CORS/GraphQL | PASS |
| `test_api_logic_reporting_cli.py` | `test_business_logic_workflow` | 15 business logic templates & evaluation | PASS |
| `test_api_logic_reporting_cli.py` | `test_reporting_csv_html_xss_and_redaction` | HTML XSS escaping, CSV rows, redaction, baseline & history rendering | PASS |
| `test_api_logic_reporting_cli.py` | `test_dynamic_device_matrix_and_runtime_inspection_mocked` | Device compatibility probe & sandbox restriction handling (mocked ADB) | PASS |
| `test_api_logic_reporting_cli.py` | `test_cli_subcommands_and_toolbox_offline` | `logic-template`, `coverage`, and `TIRToolbox.analyze_jwt` | PASS |

## 2. CLI & PDF Rendering Verification
- `python app.py --version` -> `TIR – Test, Inspection & Reporting – Version 1.0.0` (exit 0).
- `python app.py --help` -> Verified all 9 subcommands (`scan`, `dynamic`, `batch`, `sbom`, `api-test`, `logic-template`, `logic-eval`, `validate`, `coverage`).
- `ReportGenerator.export(..., "pdf")` -> Verified WeasyPrint 70.0 generated a 44,130-byte PDF deliverable (`sample_v1_report.pdf`) without errors.

## 3. Unsupported / Pending Live Environment Checks
- **Physical Android Device / Emulator ADB, Frida Server, mitmproxy, Ollama LLM, and Benchmark APKs (DIVA / InsecureBankv2 / OWASP UnCrackable)**: Not attached in this build environment; mocked/synthetic tests verified logic and interfaces, while live device UAT should be executed during operational handover.
