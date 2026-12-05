# TIR Version 1.0.0 – Application Self-Security Review & SBOM

**Reviewed Release:** `TIR – Test, Inspection & Reporting – Version 1.0.0`  
**Review Date:** 2026-12-05

## 1. Automated AST & Static Security Review of TIR Source Code
- **Scope:** All 75 active Python source files outside `venv/`, `.git/`, `archive/`, and `__pycache__/`.
- **Checks Performed:**
  - `subprocess.run(..., shell=True)` usage: **0 occurrences found**.
  - `eval()`, `exec()`, `os.system()` calls in production modules: **0 occurrences found**.
  - Unsafe `yaml.load()` calls: **0 occurrences found** (all YAML loading uses `yaml.safe_load()`).
  - Hardcoded personal paths (`C:\Users\ADMIN`, `C:\1\...`) in production code/docs: **Removed from active `README.md` and production modules**.
- **Hardening Applied During Release Consolidation:**
  - Enforced `validate_package_name` and `validate_device_serial` in `__init__` across all dynamic ADB/Frida engines (`agent_navigator.py`, `component_audit_engine.py`, `component_invoker.py`, `intent_fuzzer_engine.py`, `network_runtime_engine.py`, `root_environment_engine.py`, `root_isolation_engine.py`, `runtime_behavior_engine.py`, `runtime_verification_engine.py`, `storage_engine.py`, `runtime_inspection_engine.py`, `device_matrix.py`).
  - Enabled Jinja2 HTML/XML autoescaping (`select_autoescape(["html", "xml"])`) in both `TIROrchestrator` and `ReportGenerator`, verified against `<script>alert(1)</script>` payloads.
  - Added path-traversal protection (`validate_output_path`), archive size bounds (`config/settings.yaml`), and regex redaction (`core/security.redact_sensitive_text`) for Bearer tokens, passwords, query tokens, JWTs, AWS/Google API keys, and PEM private keys.
  - Enforced advisory-only AI boundaries in `aai_agent.py` / `aai_bridge.py`: the AI cannot confirm vulnerabilities without deterministic evidence or execute arbitrary commands.

## 2. Software Bill of Materials (SBOM)
- **Generated Artifact:** [tir_self_sbom_cdx.json](tir_self_sbom_cdx.json) (CycloneDX 1.5 JSON, **28 installed Python packages**).
- **Primary Runtime Dependencies:** `pydantic 2.14.3`, `PyYAML 6.0.3`, `pyaxmlparser 0.3.31`, `cryptography 50.0.2`, `lxml 6.1.3`, `Jinja2 3.1.6`, `weasyprint 70.0`, `pure-python-adb 0.3.0.dev0`.
- **Recommendation:** Periodically run `pip-audit` or `osv-scanner` against `docs/tir_self_sbom_cdx.json` prior to enterprise distribution in internet-connected CI runners.
