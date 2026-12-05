# TIR (Test, Inspection & Reporting)

TIR is an autonomous, standalone security verification and audit orchestration tool designed for Android mobile applications. Built around the OWASP Mobile Application Security Verification Standard (MASVS), TIR executes static analysis, orchestrates dynamic device inspections over ADB, and compiles audit deliverables via WeasyPrint without relying on external decompilation servers or cloud plugins.

---

## Architecture Overview

TIR structures the verification lifecycle across 13 dedicated workspaces:

| Tab | Category | Focus Areas |
| :---: | :--- | :--- |
| **01** | **Information Gathering & Static Setup** | APK identity, v1–v4 signing schemes, manifest permissions, hardcoded secrets, and app links. |
| **02** | **MASVS-STORAGE: Data Storage** | SharedPreferences exposure, SQLite/Room encryption, backup rules, and snapshot caching (`FLAG_SECURE`). |
| **03** | **MASVS-CRYPTO: Cryptography** | Deprecated ciphers (DES/RC4/ECB), weak hashes (MD5/SHA1), static IVs, and PRNG predictability. |
| **04** | **MASVS-AUTH: Authentication & Sessions** | Biometric Keystore bindings (`CryptoObject`), token persistence, and cleartext credential transport. |
| **05** | **MASVS-NETWORK: Network Communication** | Network Security Config (`cleartextTrafficPermitted`), certificate pinning, and custom TrustManagers. |
| **06** | **MASVS-PLATFORM: Platform Interaction** | Custom URL schemes, exported Content Providers without permissions, and unsafe WebView bridge settings. |
| **07** | **MASVS-CODE: Code Quality & Build** | `android:debuggable` flags, native binary mitigations (PIE, Stack Canary, NX, RELRO), and unsafe C imports. |
| **08** | **MASVS-RESILIENCE: Anti-Reversing** | Detection heuristics for root status, managed/native debuggers (`TracerPid`), emulators, and dynamic hooks. |
| **09** | **MASVS-PRIVACY: Privacy Testing** | Dangerous permission minimization, tracker package inventories, and Advertising ID (AAID) vs. hardware IDs. |
| **10** | **Business Logic Testing** | Structured evaluation for price manipulation, IDOR/BOLA vectors, workflow bypasses, and file upload validation. |
| **11** | **Backend API & Server-side Testing** | Query-string token leakage, debug/shadow endpoint identification, and rate-limiting validation. |
| **12** | **Supply Chain & Third-party SDKs** | Software Bill of Materials (SBOM), known library catalogs, and in-app update integrity. |
| **13** | **Logging, Crash Reporting & Alerting** | Unstripped debug logs (`Log.d`/`Log.v`), crash dump sanitization, and security event propagation. |

---

## Directory Structure

```text
tir/
├── app.py                      # Main application entrypoint / CLI runner
├── aai_agent.py                # Optional evidence-grounded Ollama AI assistant
├── aai_bridge.py               # Consolidated TIRToolbox interface for AAI
├── config/
│   └── settings.yaml           # Global paths, limits, profiles, and redaction config
├── core/
│   ├── config.py               # Settings loader
│   ├── correlation.py          # Conservative static/runtime correlation
│   ├── logic_evaluator.py      # Business logic finding recorder
│   ├── models.py               # Pydantic schemas (Findings, ValidationStatus, Session)
│   ├── orchestrator.py         # Static pipeline execution engine & report dispatcher
│   ├── regulatory.py           # RBI/SEBI/NPCI mapping & readiness summary
│   ├── rule_engine.py          # Declarative YAML rule loader
│   ├── security.py             # Input validation, path traversal guard, redaction, safe subprocess
│   ├── session.py              # Audit session persistence & assessment history
│   ├── standards.py            # OWASP MASVS/MASTG v2 catalog enricher
│   ├── test_cases.py           # Central test-case library & Automated/Assisted/Manual coverage matrix
│   └── validation.py           # Finding validation lifecycle state manager
├── docs/
│   └── WORKSPACE_MATRIX.md     # 13-workspace feature-wise implementation matrix
├── engines/
│   ├── api/                    # OpenAPI/Swagger, JWT, GraphQL, CORS, BOLA/BFLA testing
│   ├── logic/                  # 15 structured business logic workflow templates & evaluator
│   ├── static/                 # Intake (APK/Split/AAB), Manifest, DEX, ELF, Crypto, Network, Supply Chain
│   └── dynamic/                # ADB shell checks, runtime inspection, device matrix, Frida, UI exploration
├── reporting/
│   ├── exporters.py            # JSON, SARIF 2.1.0, CSV exporters & baseline diffing
│   ├── generator.py            # Standalone HTML/PDF/JSON/SARIF/CSV report generator
│   ├── runtime_metadata.py     # ADB installed package metadata collector
│   └── templates/
│       └── report_base.html    # Jinja2 executive, coverage, technical, and remediation template
├── rules/                      # Declarative YAML rule definitions (Tabs 01–13)
├── scripts/dynamic/            # Read-only device shell scripts, Frida observers, mitm_export.py
├── standards/                  # Versioned OWASP & Indian regulatory mobile control catalogs
└── tests/                      # Automated unit & integration test suite
```


### Prerequisites
1.Python 3.10+
2.Android Debug Bridge (ADB) installed and present in your system PATH.
3.WeasyPrint System Dependencies:
    
    Linux (Debian/Ubuntu):
    sudo apt-get update
    sudo apt-get install -y build-essential python3-dev libpango-1.0-0 libharfbuzz0b libpangoft2-1.0-0 libffi-dev

    macOS:
    brew install pango harfbuzz libffi

    Windows:
    Ensure the GTK3 runtime for Windows is installed and added to the environment variables if required by your WeasyPrint distribution.

### Installation

1. Clone or copy the repository to your local workspace:
    git clone <repository_url> tir
    cd tir

2. Create and activate a virtual environment:
    python -m venv venv
    # Linux/macOS
    source venv/bin/activate
    # Windows
    .\venv\Scripts\activate

3. Install the dependencies:
pip install -r requirements.txt


### Usage
1. Automated Static Verification
Run static analysis across an APK archive and export a WeasyPrint PDF report:

python -X dev app.py scan --apk "C:\Users\ADMIN\Downloads\InsecureBankv2.apk" --output report.pdf
python app.py dynamic --package jakhar.aseem.diva --duration 20 --output dynamic_report.html
Invoke-Item .\dynamic_report.html 


python aai_agent.py "C:\1\research-tools\SISAL\samples\DivaApplication.apk" llama3.1:8b
python aai_agent.py "C:\1\research-tools\SISAL\samples\DivaApplication.apk" llama3.1:8b --interactive 
 (enter - [exit] to end interactive session)
python aai_agent.py "C:\1\research-tools\SISAL\samples\DivaApplication.apk" llama3.1:8b --output unified_audit_report.html
InsecureBankv2.apk
python aai_agent.py "C:\Users\ADMIN\Downloads\InsecureBankv2.apk" llama3.1:8b --output unified_audit_report.html

2. Dynamic Sandbox Auditing
Connect an Android test device with USB debugging enabled, then execute the dynamic storage checks:
python app.py dynamic --device <DEVICE_SERIAL> --package com.example.app

3. Programmatic Execution
Integrate the orchestrator directly into automated CI/CD pipelines or test scripts:
//
from core.models import AuditSession
from core.orchestrator import TIROrchestrator

# Initialize the engine
orchestrator = TIROrchestrator(apk_path="target.apk")

# Run all automated static checks across the 13 tabs
findings = orchestrator.execute_all_automated()

# Populate the session
session = AuditSession(
    session_id="TIR-AUDIT-001",
    target_apk="target.apk",
    package_name=orchestrator.metadata.get("package_name"),
    version_name=orchestrator.metadata.get("version_name"),
    timestamp="2026-11-10",
    findings=findings
)

# Render formal PDF deliverable
orchestrator.generate_pdf_report(session, output_pdf_path="audit_report.pdf")
//


### Security Verification & Reporting Policy
TIR evaluates checks against predefined severity thresholds:
Critical / High: Direct integrity, cryptographic, or storage failures requiring immediate remediation before production deployment.
Medium / Low: Hardening oversights and defense-in-depth gaps.
Needs Review: Guided items (such as business logic workflows, external third-party domains, and biometrics) requiring manual analyst validation.

## Modular dynamic shell checks

The `dynamic` command now runs bundled, read-only Android shell checks through the selected ADB device. The first checks inspect the running app's `TracerPid` and the installed package's `DEBUGGABLE` flag. Script files live in `scripts/dynamic/`; the Python runner allow-lists script names, validates the package identifier, applies a timeout, and maps results into the standard TIR finding model.

Start the target app on the test device before the audit so process-level checks can collect evidence:

```sh
python app.py dynamic --package com.example.app --device DEVICE_SERIAL --duration 25
```

The scripts are read-only and do not install packages, alter device settings, or modify app data. Results that cannot be established (for example, when the app is not running or the package flags are unavailable) are reported as needing analyst review.


## MASVS v2 / MASTG v2 analysis and correlation

TIR writes versioned findings with MASVS controls, MASWE weaknesses, MASTG test references and status, numeric confidence, and verification state. The checked-in `standards/owasp_mobile_catalog.json` records current versus placeholder tests; mappings are evidence references and do not claim OWASP certification.

Static APK analysis now includes:

- Jetpack DataStore and Jetpack Security Crypto API reference detection. These produce review items; a library reference alone does not prove that sensitive values are stored or that a keyset is misconfigured.
- ELF header and program-header review for packaged `.so` files, including executable stack, stack-canary imports, RELRO, and debug-section indicators. Native string scanning reports high-signal secret candidates for analyst review.
- Manifest-derived exported component and deep-link targets, including HTTPS App Link `autoVerify` state; PendingIntent and SDK package fingerprints are reported conservatively.
- A versioned `dynamic_targets.json` handoff. The APK scanner emits it during static scans.

Examples:

```sh
python app.py scan --apk target.apk --targets-output dynamic_targets.json --output report.pdf
python app.py dynamic --apk target.apk --package com.example.app --targets dynamic_targets.json --device DEVICE_SERIAL --duration 25 --probe-ipc --explore --max-ui-actions 12
```

Supply one or more explicit deep links to exercise after the static scan validates their scheme/host. Flow capture and Frida observation are optional:

```sh
python app.py dynamic --apk target.apk --package com.example.app --deep-link 'https://example.com/open' --frida-tls --mitm-flows mitm_metadata.jsonl
```

For network capture, start an analyst-managed mitmproxy instance separately; TIR does not change device proxy or CA settings. Example for PowerShell:

```powershell
$env:TIR_MITM_JSONL = (Resolve-Path .).Path + '\mitm_metadata.jsonl'
mitmdump -s .\scripts\dynamic\mitm_export.py
```

The exporter records only scheme, host, method, response status, and TLS version. It excludes request/response bodies, headers, paths, query strings, and cookies. Proxy flows are not automatically attributed to the target package, so use a dedicated test device and confirm attribution before treating an observation as a finding.

Install Frida's Python bindings compatible with the device's Frida server before using `--frida-tls`. The observer attaches to an already-running process and records TLS configuration API events; it does not bypass certificate checks. Optional call-graph annotation requires an Androguard version that exposes `Analysis.get_call_graph`; unavailable or unmatched reachability remains unknown and never suppresses a finding.

Dynamic correlation runs the static scan when `--apk` is supplied, validates the target package, and combines matching evidence. Runtime non-observation is kept separate from proven unreachability. UI exploration is opt-in, bounded to 1–40 taps, skips unlabeled controls and controls with common destructive/action labels, enters no text, and never records sandbox file contents. The differential snapshot stores only paths and SHA-256 digests; app-private access may require a debuggable test build, and external-storage coverage depends on Android version and device policy.

SBOM package fingerprints are inventory hints: TIR extracts Maven metadata when packaged but does not establish exact versions for every bundled library or query a vulnerability database. Call-graph reachability is optional and annotates component findings only when the analyzer can prove a match; it never suppresses findings. Frida and proxy capture are optional adapters and require an analyst-configured test environment. No automated MASVS compliance claim is made.


## Dynamic report metadata and CI exports

Dynamic-only HTML reports collect installed package metadata through ADB. TIR resolves the base APK with `pm path`, reads the package version and SDK levels, hashes a temporary local pull, and attempts signing-certificate fingerprint extraction with `apksigner`. If the device or host tools do not expose a value, the report labels that field as unavailable or unverified.

Export findings as JSON or SARIF, and compare current findings to a prior JSON export:

```sh
python app.py scan --apk target.apk --format json --output audit.json
python app.py scan --apk target.apk --format sarif --output audit.sarif --baseline previous.json
python app.py dynamic --package com.example.app --format json --output runtime.json --baseline previous.json
```

JSON exports include stable finding fingerprints and fixed fingerprints; current items are marked New, Regressed, Fixed, or Unchanged when a baseline is supplied. SARIF exports carry the same change state in result properties. Finding identity uses rule ID, affected component, and source file, so review identity changes when the underlying target changes.


## Indian financial-sector mobile-control evidence

Static rules `STA-REG-01` through `STA-REG-06` run during APK scans. Opt-in dynamic observations are available with:

```sh
python app.py dynamic --package com.example.app --regulatory-checks
python app.py dynamic --package com.example.app --device emulator-5554 --regulatory-checks --regulatory-emulator-call
python app.py dynamic --package com.example.app --regulatory-checks --official-installer com.android.vending
```

The call simulation is restricted to emulator serials and sends an emulator-only incoming call; it requests cancellation in cleanup. Other checks read system settings, UI warning keywords, installed-package metadata, display state, proxy state, and VPN indicators. They do not change proxy/VPN/CA settings, install a RAT stub, create virtual displays, or sideload/reinstall the target. Use a dedicated test emulator and review device state after call simulations.

The checked-in `standards/indian_regulatory_mobile_catalog.json` maps rule IDs to source paragraphs and records applicability caveats. The report's Executive Regulatory Readiness Summary uses **Not Run**, **Needs Review**, **Observation**, and **Evidence Collected** states. These are evidence states, not legal compliance determinations.

**Applicability matters:** RBI DPSC 2026 is scoped to the commercial banks defined in those Directions; mobile-app requirements are in paragraph 68. SEBI CSCRF applicability differs by RE category. The NPCI UPI OC-226/2025-26 source concerns optional additional authentication methods and their security validation; it does not establish a blanket Play Store-only rule, mandatory Google SMS Retriever use, or universal call/USB-debug blocking. TIR marks OTP auto-read/sender validation as analyst-defined and leaves statutory mapping empty where the cited text does not directly prescribe that implementation. Organizational governance, operational, API, incident-response, and other non-client controls remain outside these APK/runtime rule checks.


## Enterprise Assessment Workflows (SBOM, API, Business Logic, CI/CD & Validation)

See [docs/WORKSPACE_MATRIX.md](docs/WORKSPACE_MATRIX.md) for the complete 13-workspace feature-wise implementation matrix.

```sh
# 1. Static scan with profile, evidence redaction, CSV/JSON/SARIF/HTML/PDF export, session persistence, and CI exit threshold
python app.py scan --apk target.apk --profile deep --redact --format html --output report.html --session-out session.json --fail-on high

# 2. Batch CI/CD scan across a directory of APKs
python app.py batch --dir ./apks --out-dir ./batch_reports --format json --fail-on high

# 3. Generate CycloneDX 1.5 or SPDX 2.3 SBOM
python app.py sbom --apk target.apk --format cyclonedx --output sbom_cdx.json
python app.py sbom --apk target.apk --format spdx --output sbom_spdx.json

# 4. Backend API security assessment (OpenAPI/Swagger, JWT, authorized multi-account BOLA/BFLA)
python app.py api-test --openapi openapi.yaml --config api_test_config.json --output api_report.json --redact

# 5. Structured Business Logic workflow template & evaluation
python app.py logic-template --output business_logic_workflow.json
python app.py logic-eval --input business_logic_workflow.json --output business_logic_report.html

# 6. Finding validation status tracking & workspace coverage matrix
python app.py validate --session session.json --check-id AND-PLAT-08 --status Confirmed --note "Verified via ADB probe"
python app.py coverage --session session.json --output coverage_matrix.json
```
