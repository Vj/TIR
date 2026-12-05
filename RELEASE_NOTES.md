# TIR Release Notes – Version 1.0.0

**Release Identifier:** `v1.0.0` (`TIR – Test, Inspection & Reporting – Version 1.0.0`)  
**Release Date:** 2026-12-05

## Summary
Version 1.0.0 consolidates all static, dynamic, runtime instrumentation, API security, business logic, supply-chain SBOM, regulatory readiness, reporting, CI/CD, and advisory AI capabilities into a unified, verified production release.

## Key Capabilities
- **Unified CLI (`app.py`)**: `--version`, `scan` (APK / Split APK / AAB), `dynamic`, `batch`, `sbom` (CycloneDX 1.5 & SPDX 2.3), `api-test` (OpenAPI/Swagger, JWT, GraphQL, CORS, BOLA/BFLA), `logic-template`, `logic-eval`, `validate`, and `coverage`.
- **13 OWASP MASVS Workspaces**: Full feature preservation with per-workspace `Automated / Assisted / Manual` coverage tracking.
- **Security Hardening**: Centralized input validation (`validate_package_name`, `validate_device_serial`, `validate_safe_file_path`, `validate_output_path`), Jinja2 HTML autoescaping, `shell=False` command execution, and `--redact` sensitive evidence sanitization.
- **Reporting & Exports**: Branded PDF, searchable HTML, JSON, SARIF 2.1.0, CSV, CycloneDX/SPDX SBOM, baseline diffing (`New`, `Regressed`, `Fixed`, `Unchanged`), and assessment history tracking.
- **End-User Operational Manual**: Delivered in Markdown, searchable HTML, printable PDF, and operational Excel workbook (`.xlsx`).
