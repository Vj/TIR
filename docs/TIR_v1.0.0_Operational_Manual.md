# TIR – Test, Inspection & Reporting – Version 1.0.0
## End-User Operational Manual

**Document Version:** 1.0.0  
**Target Release:** `TIR – Test, Inspection & Reporting – Version 1.0.0`  
**Audience:** Security Assessment & Penetration Testing Teams (including non-developer assessors)

---

## 10.1 Introduction

### What is TIR?
**TIR (Test, Inspection & Reporting)** is an autonomous, standalone Android mobile application security verification and assessment platform built around **OWASP MASVS v2.0 / MASTG v2** and scoped Indian financial-sector mobile controls (RBI / SEBI / NPCI).

### Supported Assessment Types
- **Static Application Security Testing (SAST):** APK, Split APK (`.apks`/`.xapk`/directory), and `.aab` container intake, Manifest, DEX bytecode, native ELF binaries, Network Security Config, privacy, logging, and SBOM/supply-chain checks.
- **Dynamic Application Security Testing (DAST):** Live ADB runtime inspection (`TracerPid`, `DEBUGGABLE`, UID, running services, granted permissions, sandbox storage/SQLite, Logcat, UI exploration, IPC/deep-link probing).
- **Optional Runtime Instrumentation & Traffic Inspection:** Attach-only Frida observation (`--frida-tls`, `--frida-runtime`) and metadata-only `mitmproxy` flow analysis (`--mitm-flows`).
- **Backend API & Business Logic Testing:** OpenAPI/Swagger auditing, JWT analysis, GraphQL introspection, authorized multi-account BOLA/BFLA testing (`api-test`), and 15 structured business logic workflow templates (`logic-template`, `logic-eval`).
- **Advisory AI Assistance:** Optional local Ollama assistant (`aai_agent.py`) grounded strictly in deterministic scanner evidence.

### Supported Android Environments
- Physical Android devices (USB debugging enabled, rooted or non-rooted)
- Android Studio / AVD emulators across Android API levels (e.g., API 26–35+)
- Multiple CPU ABIs (`arm64-v8a`, `armeabi-v7a`, `x86`, `x86_64`)

### Automation vs. Manual Validation Boundaries
- **Automated:** Hashes, certificates, manifest flags, DEX/ELF patterns, SBOM generation, `TracerPid`/`DEBUGGABLE`, and baseline exports run without human intervention.
- **Assisted:** Evidence collected by TIR (e.g., DataStore references, native unsafe C symbols, sandbox restrictions, proxy TLS interception, rate-limit checks) that requires assessor review.
- **Manual:** Complex business logic workflows (`BL-01`–`BL-15`), multi-account authorization context, and privacy-policy adequacy require human testing and judgment.
- **Important Limitation:** Static pattern matches are classified as `Detected` or `Needs Validation`, never automatically `Confirmed` exploitable vulnerabilities.

![TIR v1.0.0 CLI Overview](assets/tir_v1_cli_screenshot.png)

---

## 10.2 Installation and Setup (Windows)

### Prerequisites
1. **Python 3.10+** (verified on Python 3.14.7)
2. **Android SDK Platform-Tools (`adb` and optional `apksigner` / `bundletool`)** added to Windows `PATH`
3. **GTK3 Runtime for Windows** (required by WeasyPrint for PDF generation; HTML export works even without GTK3)
4. **Optional:** `frida` / `frida-server` (for `--frida-tls` / `--frida-runtime`), `mitmproxy` (for `--mitm-flows`), and `ollama` (for `aai_agent.py`)

### Step-by-Step Installation
```powershell
# 1. Clone repository and enter workspace
git clone https://github.com/Vj/TIR.git
cd TIR

# 2. Create and activate Python virtual environment
python -m venv venv
.\venv\Scripts\activate

# 3. Install dependencies
pip install -r requirements.txt

# 4. Verify Version 1.0.0 installation
.\venv\Scripts\python.exe app.py --version
# Expected: TIR – Test, Inspection & Reporting – Version 1.0.0
```

### ADB & Device / Emulator Setup
```powershell
# Verify ADB is on PATH
adb version

# Enable USB Debugging on the Android device (Developer Options -> USB Debugging)
# Connect USB cable or start Android Emulator, then check authorized devices:
adb devices -l
```
- **Multiple devices:** Copy the exact serial from `adb devices` (e.g., `emulator-5554`) and pass `--device emulator-5554`.
- **Optional Frida:** Match `pip install frida` version with the `frida-server` binary running on the test device.
- **Optional Ollama AI:** Start `ollama serve` and pull a local model (`ollama pull llama3.1:8b`).

---

## 10.3 Application and APK Intake

Before security testing begins, TIR computes file integrity hashes and builds the complete attack-surface inventory:
```powershell
.\venv\Scripts\python.exe app.py scan --apk samples\target.apk --targets-output dynamic_targets.json --output report.pdf
```
TIR automatically records in every report header:
- **Application Name & Package Name**
- **Version Name & Version Code**
- **Min SDK & Target SDK & Debuggable Flag**
- **File Size, SHA-256, and SHA-512**
- **Signing Certificate Subject, Issuer, Validity Window, SHA-256 Fingerprint & Schemes (`v1`, `v2`, `v3`, `v4`)**
- **Permissions, Exported Components, Deep Links, Network Configs, Native Libraries & Embedded SDKs**

Supported package formats: `.apk`, Split APK bundles (`.apks`, `.xapk`, or directory of `.apk` splits), and `.aab` (uses `bundletool` automatically when present, or inspects bundle metadata cleanly).

---

## 10.4 Workspace-Wise Operating Instructions (Workspaces 01–13)

### Workspace 01 – Information Gathering & Static Setup
1. **Purpose:** Establish package identity, integrity hashes, signing trust, secrets, and attack surface.
2. **Security Objective:** Detect unsigned/v1-only APKs, debuggable flags, hardcoded keys, and tamper artifacts.
3. **When to Use:** First step of every engagement.
4. **Required Inputs:** `.apk`, `.apks`/`.xapk`, or `.aab` file.
5. **Prerequisites:** Python environment ready.
6. **Execution Steps & Command:** `.\venv\Scripts\python.exe app.py scan --apk samples\target.apk --output w01_report.html --format html`
7. **Expected Output:** App ID header + `AND-RECON-01`, `AND-RECON-02`, `AND-RECON-04`, `STA-035`, `TIR-INTAKE-01`.
8. **Interpretation:** Confirm SHA-256/SHA-512 match client handover; verify `v2`/`v3` signing is active and `Debuggable` is `False`.
9. **Evidence:** Preserve generated HTML/PDF and `dynamic_targets.json`.
10. **Common Errors / Troubleshooting:** Invalid/corrupt ZIP -> verify APK integrity hash.
11. **References:** OWASP MASVS-CODE-4 / MASTG-TEST-0288.

### Workspace 02 – MASVS-Storage
1. **Purpose:** Detect insecure local storage (SharedPreferences, SQLite/Room, DataStore, backup, clipboard, keyboard cache, `FLAG_SECURE`).
2. **Security Objective:** Ensure sensitive tokens and PII are encrypted at rest and excluded from backups/caches.
3. **When to Use:** Every mobile assessment.
4. **Required Inputs:** APK + optional ADB device (debuggable QA build or rooted device for sandbox inspection).
5. **Prerequisites:** Launch target app and perform login/actions before dynamic run.
6. **Command:** `.\venv\Scripts\python.exe app.py dynamic --apk samples\target.apk --package com.example.app --explore --output dyn_report.html`
7. **Expected Output:** `AND-STOR-01`, `DYN-035`, `AND-STOR-05`, `STA-STOR-KEYBOARD`, `DYN-SANDBOX-01`.
8. **Interpretation:** If `DYN-SANDBOX-01` reports `Sandbox Data Directory Restricted`, do **not** treat storage as passed; retest on a debuggable QA build.
9. **Evidence:** Screenshot/log evidence or `run-as` file diff hashes.
10. **Common Errors / Troubleshooting:** `run-as: package not debuggable` -> use QA debuggable build.
11. **References:** OWASP MASVS-STORAGE-1, MASVS-STORAGE-2.

### Workspace 03 – MASVS-Crypto
1. **Purpose:** Identify broken ciphers (DES, 3DES, RC4, AES/ECB), weak hashes (MD5, SHA-1), static IVs, predictable PRNGs, weak KDF/RSA, and Keystore misuse.
2. **Security Objective:** Enforce authenticated encryption (`AES-GCM`), `SecureRandom`, and hardware-backed `AndroidKeyStore`.
3. **When to Use:** All apps handling tokens, PII, local encryption, or signatures.
4. **Required Inputs:** Target APK (optional Frida device for `--frida-runtime`).
5. **Command:** `.\venv\Scripts\python.exe app.py scan --apk samples\target.apk --profile deep --output crypto_report.html --format html`
6. **Expected Output:** `AND-CRYP-01`, `AND-CRYP-02`, `STA-023`, `STA-DEX-CRYPTO` with class/method context.
7. **Interpretation:** Verify whether flagged MD5/SHA-1 calls protect security data vs. benign cache checksums.
8. **Evidence:** Class/method reference + optional Frida `crypto.cipher_getInstance` events.
9. **Troubleshooting:** High volume in third-party SDKs -> check `Class/Method` tag to prioritize first-party code.
10. **References:** OWASP MASVS-CRYPTO-1, MASVS-CRYPTO-2.

### Workspace 04 – MASVS-Auth
1. **Purpose:** Audit biometric `CryptoObject` binding, session/refresh token persistence, logout purge, and auth bypass.
2. **Security Objective:** Prevent client-side biometric/auth bypasses and lingering session tokens.
3. **When to Use:** Any app with login, PIN, or biometric authentication.
4. **Required Inputs:** APK + ADB device + authorized test credentials for API/manual tests.
5. **Command:** `.\venv\Scripts\python.exe app.py dynamic --apk samples\target.apk --package com.example.app --frida-runtime`
6. **Expected Output:** `AND-AUTH-03`, `STA-DEX-AUTH`, `DYN-027`, `DYN-036`.
7. **Interpretation:** Confirm `BiometricPrompt` uses a `CryptoObject`; validate logout clears tokens on both client and server.
8. **Evidence:** Frida hook events, post-logout sandbox/API replay responses.
9. **Troubleshooting:** App not logged in -> authenticate with test account during Logcat/Frida window.
10. **References:** OWASP MASVS-AUTH-1, MASVS-AUTH-2.

### Workspace 05 – MASVS-Network
1. **Purpose:** Audit Network Security Config, cleartext traffic, TrustManagers, HostnameVerifiers, pinning expiration/backup pins, and proxy/TLS behavior.
2. **Security Objective:** Enforce HTTPS, strict certificate validation, and properly configured pinning.
3. **When to Use:** Every networked app.
4. **Required Inputs:** APK + optional `mitmdump -s scripts/dynamic/mitm_export.py` JSONL + optional `--frida-tls`.
5. **Command:** `.\venv\Scripts\python.exe app.py dynamic --apk samples\target.apk --package com.example.app --frida-tls --mitm-flows mitm_metadata.jsonl`
6. **Expected Output:** `AND-NETW-01`–`06`, `STA-026`, `TIR-NETWORK-CLEARTEXT`, `TIR-NETWORK-INTERCEPTED-TLS`, `TIR-FRIDA-TLS-HOOKS`.
7. **Interpretation:** Verify `<pin-set>` has future expiration and >=2 pins; confirm proxy flows belong to target package on a dedicated device.
8. **Evidence:** XML config excerpt + JSONL flow counts + TLS hook summary.
9. **Troubleshooting:** Empty proxy flows -> confirm test device Wi-Fi proxy points to `mitmdump` host/port.
10. **References:** OWASP MASVS-NETWORK-1, MASVS-NETWORK-2.

### Workspace 06 – MASVS-Platform
1. **Purpose:** Audit exported components, intent injection, deep links/App Links, Task Hijacking, FileProvider paths, PendingIntents, and WebViews.
2. **Security Objective:** Prevent unauthorized component invocation, URL scheme abuse, and WebView bridges/file exposure.
3. **When to Use:** All apps with IPC, deep links, or WebViews.
4. **Required Inputs:** APK + ADB device + `dynamic_targets.json`.
5. **Command:** `.\venv\Scripts\python.exe app.py dynamic --apk samples\target.apk --package com.example.app --targets dynamic_targets.json --probe-ipc --deep-link "https://example.com/open"`
6. **Expected Output:** `AND-PLAT-03/04/08`, `STA-MANIFEST-TASK`, `STA-MANIFEST-FILEPROVIDER`, `TIR-DEEPLINK`, `TIR-PENDINGINTENT`, `DYN-031/032`.
7. **Interpretation:** Verify exported activities/services/providers enforce `signature` permissions or reject untrusted extras.
8. **Evidence:** Manifest attributes + ADB launch output + screenshots.
9. **Troubleshooting:** Deep link rejected by TIR -> confirm scheme/host is explicitly declared in `dynamic_targets.json`.
10. **References:** OWASP MASVS-PLATFORM-1, MASVS-PLATFORM-2.

### Workspace 07 – MASVS-Code
1. **Purpose:** Inspect `android:debuggable`, native ELF mitigations (Canary, NX, PIE, RELRO, RPATH), JNI symbols, unsafe C imports, deserialization, and Zip Slip.
2. **Security Objective:** Ensure release builds strip debug flags and compile native code with full hardening.
3. **When to Use:** Every APK (especially apps with `.so` libraries).
4. **Required Inputs:** Target APK (+ ADB device for `DYN-SHELL-002`).
5. **Command:** `.\venv\Scripts\python.exe app.py scan --apk samples\target.apk --output code_report.html --format html`
6. **Expected Output:** `AND-CODE-02`, `AND-CODE-05` (`Needs Review`), `STA-NATIVE-JNI`, `TIR-NATIVE-HARDENING`, `STA-DEX-DESERIALIZATION`, `STA-DEX-FILEOPS`, `DYN-SHELL-002`.
7. **Interpretation:** Imported C functions (`AND-CODE-05`) are flagged `Needs Review`; inspect call-site bounds before classifying as confirmed.
8. **Evidence:** ELF header summary + `dumpsys package` `DEBUGGABLE` state.
9. **Troubleshooting:** Missing `.so` libraries -> Java/Kotlin-only apps cleanly skip native rules.
10. **References:** OWASP MASVS-CODE-1, MASVS-CODE-4.

### Workspace 08 – MASVS-Resilience
1. **Purpose:** Evaluate static & runtime root, emulator, debugger (`TracerPid`), hooking detection, UID, and running services.
2. **Security Objective:** Verify anti-reversing posture without misclassifying clean test devices as app failures.
3. **When to Use:** High-assurance / fintech apps.
4. **Required Inputs:** APK + physical/emulator ADB device (rooted device required to test root detection response).
5. **Command:** `.\venv\Scripts\python.exe app.py dynamic --apk samples\target.apk --package com.example.app --duration 25`
6. **Expected Output:** `AND-RESL-01/02/03/05`, `DYN-SHELL-001`, `DYN-RUNTIME-01`, `ROT-021`, `ROT-022`.
7. **Interpretation:** Check `device_compatibility` in session JSON; a clean non-rooted device returning `ROT-021 Needs Review` is expected context, not a flaw.
8. **Evidence:** `TracerPid`, `PID`, `UID`, running services list.
9. **Troubleshooting:** `STATE=NOT_RUNNING` -> launch the app on the device before starting `dynamic`.
10. **References:** OWASP MASVS-RESILIENCE-1 through 4.

### Workspace 09 – MASVS-Privacy
1. **Purpose:** Audit dangerous permissions, persistent hardware IDs (`IMEI`/`ANDROID_ID`/`MAC`), Advertising ID, and embedded trackers.
2. **Security Objective:** Enforce data minimization and transparent user consent.
3. **When to Use:** All consumer/enterprise mobile apps.
4. **Required Inputs:** Target APK.
5. **Command:** `.\venv\Scripts\python.exe app.py scan --apk samples\target.apk --output privacy_report.html --format html`
6. **Expected Output:** `AND-PRIV-01`, `STA-DEX-PRIVACY`, `STA-SUPPLY-TRACKERS`, Permissions Inventory table.
7. **Interpretation:** Cross-check requested permissions and hardware IDs against documented business need and privacy policy.
8. **Evidence:** Permissions table + matched hardware ID APIs + tracker SDK list.
9. **References:** OWASP MASVS-PRIVACY-1.

### Workspace 10 – Business Logic Testing
1. **Purpose:** Structure manual & account-based testing across 15 business logic scenarios (`BL-01`–`BL-15`).
2. **Security Objective:** Detect price/quantity/coupon/replay/approval/workflow bypasses and multi-account logic flaws.
3. **When to Use:** All transactional, fintech, e-commerce, and multi-role apps.
4. **Required Inputs:** Approved non-production test accounts and workflow JSON template.
5. **Commands:**
   ```powershell
   .\venv\Scripts\python.exe app.py logic-template --output business_logic_workflow.json
   # Fill tested/is_vulnerable/endpoint/test_payload/observed_response, then evaluate:
   .\venv\Scripts\python.exe app.py logic-eval --input business_logic_workflow.json --output business_logic_report.html
   ```
6. **Expected Output:** Tab 10 findings with expected vs. actual behavior and PoC fields.
7. **References:** OWASP MASVS / WSTG Business Logic Testing.

### Workspace 11 – Backend API & Server-Side Testing
1. **Purpose:** Inspect OpenAPI/Swagger specs, JWTs, GraphQL introspection, CORS, OAuth2, mass assignment, file uploads, and authorized BOLA/BFLA.
2. **Security Objective:** Verify server-side object/function authorization and token security using designated test accounts only.
3. **When to Use:** Any app backed by REST/GraphQL APIs.
4. **Required Inputs:** `openapi.yaml`/`json`, optional JWT, and authorized `api_test_config.json`.
5. **Command:** `.\venv\Scripts\python.exe app.py api-test --openapi openapi.yaml --config api_test_config.json --output api_report.json --redact`
6. **Expected Output:** `API-SPEC-01`, `API-JWT-01`, `API-OAUTH-01`, `API-MASS-01`, `API-UPLOAD-01`, `API-BOLA-01`, `API-BFLA-01`, `API-CORS-01`, `API-GRAPHQL-01`.
7. **Interpretation:** Confirm Account B accessing Account A's test object (`API-BOLA-01`) or admin route (`API-BFLA-01`) is reproduced against authorized test data only.
8. **References:** OWASP API Security Top 10 (API1–API10).

### Workspace 12 – Supply Chain & Third-Party SDKs
1. **Purpose:** Inventory embedded SDKs/native libs, export CycloneDX 1.5 / SPDX 2.3 SBOMs, and correlate conservative CVE advisories.
2. **Security Objective:** Identify outdated/vulnerable dependencies and debug SDKs accidentally shipped in release builds (e.g., Stetho, LeakCanary).
3. **When to Use:** Every engagement and CI release gate.
4. **Commands:**
   ```powershell
   .\venv\Scripts\python.exe app.py sbom --apk samples\target.apk --format cyclonedx --output sbom_cdx.json --online-cve
   .\venv\Scripts\python.exe app.py sbom --apk samples\target.apk --format spdx --output sbom_spdx.json
   ```
5. **Expected Output:** Valid CycloneDX/SPDX JSON + `STA-032`, `TIR-DEPENDENCY-SBOM`, `STA-SUPPLY-CVE` (`Needs Review`).
6. **Interpretation:** CVE hits indicate dependency risk; validate reachability before treating as confirmed exploitable flaws.
7. **References:** OWASP MASVS-CODE-3 / CycloneDX 1.5 / SPDX 2.3.

### Workspace 13 – Logging, Crash Reporting & Alerting
1. **Purpose:** Detect unstripped debug logs (`Log.d`/`Log.v`), sensitive exception telemetry, and live Logcat token/credential leakage.
2. **Security Objective:** Prevent sensitive user/session data from leaking to device logs or crash pipelines.
3. **When to Use:** Every static and dynamic assessment.
4. **Command:** `.\venv\Scripts\python.exe app.py dynamic --apk samples\target.apk --package com.example.app --duration 30 --redact`
5. **Expected Output:** `AND-LOGM-03`, `STA-DEX-LOGGING`, `DYN-LOG-01` (with tokens redacted in `--redact` outputs).
6. **References:** OWASP MASVS-STORAGE-2.

---

## 10.5 Static Assessment Procedure

```powershell
# 1. Run deep static scan, save session JSON, history log, and redacted HTML/PDF
.\venv\Scripts\python.exe app.py scan `
  --apk samples\target.apk `
  --profile deep `
  --targets-output dynamic_targets.json `
  --session-out session.json `
  --history audit_history.json `
  --redact `
  --format html `
  --output static_report.html

# 2. Export CI artifacts (SARIF & CSV)
.\venv\Scripts\python.exe app.py scan --apk samples\target.apk --format sarif --output audit.sarif --baseline previous.json
.\venv\Scripts\python.exe app.py scan --apk samples\target.apk --format csv --output audit.csv --redact
```

![TIR v1.0.0 Report Preview](assets/tir_v1_report_preview.png)

---

## 10.6 Dynamic Assessment Procedure

1. Connect test device/emulator and verify authorization: `adb devices -l`
2. Launch target app on the device and log in with an approved test account.
3. Execute dynamic audit correlated with static scan:
   ```powershell
   .\venv\Scripts\python.exe app.py dynamic `
     --apk samples\target.apk `
     --package com.example.app `
     --device emulator-5554 `
     --targets dynamic_targets.json `
     --duration 25 `
     --probe-ipc `
     --explore `
     --max-ui-actions 12 `
     --redact `
     --output dynamic_report.html
   ```
4. **Device Environment Differences:**
   - **Physical Non-Rooted:** Tests release behavior safely; internal `/data/data/<pkg>` access requires a debuggable build (`run-as`), otherwise reported as `Needs Review`.
   - **Physical Rooted:** Allows root-detection validation (`ROT-021`) and full sandbox verification.
   - **Emulator:** Supports emulator-only regulatory call simulation (`--regulatory-emulator-call`) and clean repeatable snapshots.

---

## 10.7 API and Business Logic Testing

Create an authorized `api_test_config.json` containing only non-production test accounts and test object IDs:
```json
{
  "base_url": "https://staging-api.example.test",
  "test_accounts": {
    "account_a": {"headers": {"Authorization": "Bearer TEST_TOKEN_A"}},
    "account_b": {"headers": {"Authorization": "Bearer TEST_TOKEN_B"}}
  },
  "bola_checks": [{"path": "/api/v1/orders/1001", "method": "GET"}],
  "bfla_checks": [{"path": "/api/v1/admin/users", "method": "GET"}],
  "endpoints": ["/api/v1/orders/1001"],
  "graphql_endpoint": "/graphql",
  "rate_limit_endpoint": "/api/v1/orders/1001"
}
```
Run `.\venv\Scripts\python.exe app.py api-test --openapi openapi.yaml --config api_test_config.json --output api_report.html --format html --redact`.

---

## 10.8 Understanding Security Findings & Validation Statuses

| Status / Severity | Meaning | Required Assessor Action |
|---|---|---|
| **Critical / High** | Severe security control weakness (cleartext creds, TrustAll TLS, BOLA, debuggable release) | Triage immediately; reproduce and confirm before remediation filing |
| **Medium / Low** | Hardening gaps and defense-in-depth weaknesses | Schedule remediation in upcoming release cycle |
| **Informational / Pass** | Verified baseline control or inventory item | Archive as supporting evidence |
| **Needs Review** | Assisted/ambiguous item or environment-restricted check | Perform manual validation and update status |
| **Detected / Needs Validation** | Initial static or unverified match | Validate dynamically or via source review |
| **Confirmed** | Verified reproducible vulnerability with PoC evidence | Include in final executive & developer report |
| **False Positive / Not Reproducible / N/A** | Disproved during manual review or out of scope | Record justification via `app.py validate` |
| **Remediated / Retest Required** | Fix applied / awaiting retest | Re-run scan with `--baseline` to verify fix |

Update validation statuses cleanly:
```powershell
.\venv\Scripts\python.exe app.py validate --session session.json --check-id AND-PLAT-08 --status Confirmed --note "Verified activity launches without auth"
```

---

## 10.9 Report Generation & Exports

- **PDF Report:** `--format pdf --output audit_report.pdf` (Executive Summary, Workspace Coverage Matrix, Technical Findings, Developer Remediation & Retest Procedures, Regulatory Readiness).
- **Searchable HTML Report:** `--format html --output audit_report.html` (interactive severity/status filters + collapsible sections).
- **Machine-Readable CI Exports:** `--format json`, `--format sarif`, `--format csv`, plus `--redact` and `--baseline previous.json`.
- **Sample Output:** See `docs/sample_v1_report.html`.

---

## 10.10 Troubleshooting Guide

| Error / Symptom | Likely Reason | Resolution | Verification Command |
|---|---|---|---|
| `'python' is not recognized` | Python not in system `PATH` | Use `.\venv\Scripts\python.exe` or reinstall Python with PATH enabled | `.\venv\Scripts\python.exe --version` |
| `ModuleNotFoundError` / missing dependency | Virtual environment not activated or packages not installed | Activate `venv` and run `pip install -r requirements.txt` | `.\venv\Scripts\python.exe -m pip list` |
| `'adb' is not recognized` | Android SDK Platform-Tools missing from `PATH` | Add `platform-tools` folder to Windows `PATH` | `adb version` |
| `device unauthorized` | USB debugging RSA prompt not accepted on phone | Unlock phone and tap **Allow USB debugging** | `adb devices` |
| `more than one device/emulator` | Multiple ADB targets connected | Pass `--device <SERIAL>` explicitly | `adb devices -l` |
| `package was not found` | Incorrect `--package` name or app not installed | List installed packages and match exact ID | `adb shell pm list packages \| findstr example` |
| `STATE=NOT_RUNNING` / skipped shell check | Target app was not launched before `dynamic` | Open the app on the device first, then re-run | `adb shell pidof com.example.app` |
| `Sandbox access restricted` | Release build disables `run-as` | Use debuggable QA build or authorized rooted device | `adb shell run-as com.example.app ls` |
| `Frida observer unavailable` | `frida` Python bindings or `frida-server` missing/mismatched | Match `frida` pip version to device `frida-server` | `.\venv\Scripts\python.exe -c "import frida; print(frida.__version__)"` |
| `WeasyPrint native GTK library not found` | Windows GTK3 runtime missing | Install GTK3 for Windows or use `--format html` | `.\venv\Scripts\python.exe -c "import weasyprint"` |
| `APK archive could not be analyzed` | Corrupt or truncated APK file | Re-obtain APK and verify SHA-256 hash | `certutil -hashfile target.apk SHA256` |
| `AAB partial static scope` | `bundletool` not installed on `PATH` | Install `bundletool` on `PATH` or supply built `.apk` | `where bundletool` |
| `Incomplete / partial batch assessment` (exit `3`) | One or more APKs in `--dir` failed parsing | Inspect `batch_summary.json` for failed APK path | `type tir_batch_reports\batch_summary.json` |

---

## 10.11 Practical Training Exercises

### Exercise 1 – DIVA Android (Static + Local Storage + Platform)
- **Objective:** Identify hardcoded secrets, SQLi heuristics, insecure storage, and exported components.
- **Setup:** Download DIVA APK to `samples\DivaApplication.apk`; install on emulator (`adb install samples\DivaApplication.apk`).
- **Steps:** Run `.\venv\Scripts\python.exe app.py scan --apk samples\DivaApplication.apk --targets-output diva_targets.json --output diva_static.html --format html` then launch DIVA and run `dynamic --apk samples\DivaApplication.apk --package jakhar.aseem.diva --targets diva_targets.json --probe-ipc --output diva_dyn.html`.
- **Expected Findings:** `AND-RECON-02` (debuggable), `AND-RECON-04` (hardcoded secrets), `AND-PLAT-08` (exported activities), `STA-033` (SQLi heuristic), `AND-STOR-01`/`DYN-035` (plaintext SharedPrefs/SQLite).
- **Evidence & Remediation:** Collect screenshots/sandbox output; disable `debuggable`, encrypt local storage, unexport internal activities.

### Exercise 2 – InsecureBankv2 (Crypto, Network & Logging)
- **Objective:** Detect weak ciphers, cleartext network usage, insecure BroadcastReceivers, and Logcat leaks.
- **Steps:** `.\venv\Scripts\python.exe app.py scan --apk samples\InsecureBankv2.apk --output ib_static.pdf` and `dynamic --apk samples\InsecureBankv2.apk --package com.android.insecurebankv2 --duration 25 --redact --output ib_dyn.html`.
- **Expected Findings:** `AND-CRYP-01`, `AND-NETW-01`, `AND-PLAT-08`, `AND-LOGM-03`, `DYN-LOG-01`.

### Exercise 3 – OWASP UnCrackable (Native Hardening & Resilience)
- **Objective:** Inspect ELF protections (`NX`, `PIE`, `Canary`, `RELRO`), `TracerPid`, and root/debug detection behavior.
- **Steps:** Run `scan` for native ELF results and `dynamic --package owasp.mstg.uncrackable1 --frida-runtime` on a test device.
- **Expected Findings:** `AND-CODE-02`, `TIR-NATIVE-HARDENING`, `AND-RESL-01/02`, `DYN-SHELL-001`.

---

## 10.12 Operational Checklists

*(Also provided in `docs/TIR_v1.0.0_Operational_Checklist.xlsx`.)*

- **Before Assessment:** Signed authorization/RoE; `app.py --version` verified (`1.0.0`); original APK SHA-256/SHA-512 recorded; dedicated test device & test accounts prepared.
- **During Assessment:** Static scan + `dynamic_targets.json` generated; `adb devices` authorized; dynamic run executed with app active; API & Business Logic tests run only on test accounts/objects.
- **After Assessment:** All `Needs Review` items triaged; `app.py validate` used to set `Confirmed` / `False Positive` / `Remediated`; `--baseline` diff executed for retests.
- **Evidence & Report QA:** `--redact` enabled for external/client reports; no raw credentials/tokens in HTML/PDF; Executive Summary, Coverage Matrix, Technical Details, and Remediation sections verified before closure.
