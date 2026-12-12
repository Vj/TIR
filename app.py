# app.py
import argparse
import datetime
import json
import os
from pathlib import Path
import sys
import tempfile
import time

from core.config import VERSION_BANNER
from core.correlation import correlate_findings
from core.models import AnalysisType, AuditSession, CheckStatus, Severity, ValidationStatus, VerificationStatus
from core.orchestrator import TIROrchestrator
from core.regulatory import enrich_regulatory_findings
from core.security import redact_findings, validate_package_name
from core.session import append_assessment_history, load_session, save_session
from core.standards import enrich_findings
from core.test_cases import compute_workspace_coverage_matrix, get_central_test_case_library
from core.validation import classify_findings_lifecycle, update_finding_validation
from engines.api.api_security_engine import APISecurityEngine
from engines.api.openapi_generator import OpenAPISkeletonGenerator
from engines.dynamic.adb_client import ADBBridge
from engines.dynamic.component_audit_engine import ComponentAuditEngine
from engines.dynamic.deeplink_runtime_engine import DeepLinkRuntimeEngine
from engines.dynamic.device_matrix import DeviceCompatibilityMatrix
from engines.dynamic.frida_tls_observer import FridaTLSObserver
from engines.dynamic.indian_regulatory_runtime import IndianRegulatoryRuntimeEngine
from engines.dynamic.logcat_watcher import LogcatWatcher
from engines.dynamic.network_capture_engine import NetworkCaptureEngine
from engines.dynamic.root_environment_engine import RootEnvironmentEngine
from engines.dynamic.root_isolation_engine import RootIsolationEngine
from engines.dynamic.runtime_behavior_engine import RuntimeBehaviorEngine
from engines.dynamic.runtime_coverage_engine import RuntimeCoverageEngine
from engines.dynamic.runtime_inspection_engine import RuntimeInspectionEngine
from engines.dynamic.runtime_verification_engine import RuntimeVerificationEngine
from engines.dynamic.shell_test_engine import ShellTestEngine
from engines.logic.business_logic_engine import BusinessLogicEngine
from engines.static.intake_engine import IntakeEngine
from engines.static.supply_chain_engine import SupplyChainEngine
from reporting.exporters import export_findings
from reporting.generator import ReportGenerator
from reporting.integrations import (
    export_defectdojo_json,
    export_jira_issues_json,
    export_mobsf_summary,
    import_burp_xml_endpoints,
)


_SEVERITY_RANK = {
    Severity.INFO.value: 0,
    Severity.LOW.value: 1,
    Severity.MEDIUM.value: 2,
    Severity.HIGH.value: 3,
    Severity.CRITICAL.value: 4,
}


def _should_fail_ci(findings, fail_on: str | None) -> bool:
    if not fail_on:
        return False
    threshold = _SEVERITY_RANK.get(fail_on.capitalize(), 3)
    return any(
        f.status == CheckStatus.FAIL and _SEVERITY_RANK.get(f.severity.value, 0) >= threshold
        for f in findings
    )


def main():
    parser = argparse.ArgumentParser(description="TIR Standalone Mobile Security Scanner")
    parser.add_argument("--version", action="version", version=VERSION_BANNER)
    subparsers = parser.add_subparsers(dest="command", help="Command to run")

    # 1. Static Scan Subcommand
    scan_parser = subparsers.add_parser("scan", help="Run automated static analysis across all workspaces")
    scan_parser.add_argument("--apk", required=True, help="Path to target APK, Split APK bundle (.apks/.xapk/dir), or .aab")
    scan_parser.add_argument("--output", default="report.pdf", help="Output path for the generated report")
    scan_parser.add_argument("--targets-output", default="dynamic_targets.json", help="Static-to-dynamic target seed JSON path")
    scan_parser.add_argument("--format", choices=("pdf", "html", "json", "sarif", "csv"), default="pdf", help="Report format")
    scan_parser.add_argument("--baseline", help="Previous JSON report for New/Fixed/Regressed comparison")
    scan_parser.add_argument("--profile", choices=("quick", "standard", "deep", "regulatory"), default="standard", help="Assessment depth profile")
    scan_parser.add_argument("--redact", action="store_true", help="Redact sensitive tokens/secrets in exported evidence")
    scan_parser.add_argument("--online-cve", action="store_true", help="Opt in to querying OSV.dev batch API for versioned Maven dependencies")
    scan_parser.add_argument("--verify-cloud", action="store_true", help="Opt in to read-only Firebase /.json exposure probe")
    scan_parser.add_argument("--verify-applinks", action="store_true", help="Opt in to fetching /.well-known/assetlinks.json for HTTPS App Links")
    scan_parser.add_argument("--openapi-output", help="Optional path to write auto-discovered OpenAPI 3.0.3 skeleton JSON")
    scan_parser.add_argument("--api-config-output", help="Optional path to write draft api_test_config.json")
    scan_parser.add_argument("--fail-on", choices=("low", "medium", "high", "critical"), help="Return exit code 2 if FAIL findings meet/exceed severity threshold")
    scan_parser.add_argument("--session-out", help="Optional path to persist full AuditSession JSON")
    scan_parser.add_argument("--history", help="Optional assessment history JSON log path")

    # 2. Dynamic Live Audit Subcommand
    dyn_parser = subparsers.add_parser("dynamic", help="Run active runtime audit with sandbox, root, and behavior checks")
    dyn_parser.add_argument("--apk", help="Optional path to target APK for static context")
    dyn_parser.add_argument("--package", required=True, help="Target application package name (e.g., com.target.app)")
    dyn_parser.add_argument("--activity", help="Specific target activity name to test for FLAG_SECURE (optional)")
    dyn_parser.add_argument("--device", help="ADB device identifier (optional)")
    dyn_parser.add_argument("--duration", type=int, default=25, help="Monitoring capture duration in seconds")
    dyn_parser.add_argument("--output", default="dynamic_report.html", help="Output report path")
    dyn_parser.add_argument("--targets", help="Optional dynamic_targets.json produced by a static scan")
    dyn_parser.add_argument("--explore", action="store_true", help="Opt in to bounded, non-destructive UI exploration and sandbox file hashing")
    dyn_parser.add_argument("--probe-ipc", action="store_true", help="Opt in to manifest-seeded service and read-only Content Provider probes")
    dyn_parser.add_argument("--frida-tls", action="store_true", help="Opt in to attach-only Frida observation of TLS configuration APIs")
    dyn_parser.add_argument("--frida-runtime", action="store_true", help="Opt in to attach-only Frida observation of crypto, biometric, WebView, and debugger APIs")
    dyn_parser.add_argument("--mitm-flows", help="Optional metadata-only JSONL flow export from scripts/dynamic/mitm_export.py")
    dyn_parser.add_argument("--deep-link", action="append", default=[], help="Opt-in URI to invoke; must match an explicitly exported static target. May be repeated.")
    dyn_parser.add_argument("--max-ui-actions", type=int, default=12, help="Maximum UI taps when --explore is enabled (1-40)")
    dyn_parser.add_argument("--format", choices=("html", "pdf", "json", "sarif", "csv"), default="html", help="Report format")
    dyn_parser.add_argument("--baseline", help="Previous JSON report for New/Fixed/Regressed comparison")
    dyn_parser.add_argument("--redact", action="store_true", help="Redact sensitive tokens/secrets in exported evidence")
    dyn_parser.add_argument("--fail-on", choices=("low", "medium", "high", "critical"), help="Return exit code 2 if FAIL findings meet/exceed severity threshold")
    dyn_parser.add_argument("--session-out", help="Optional path to persist full AuditSession JSON")
    dyn_parser.add_argument("--regulatory-checks", action="store_true", help="Run read-only RBI/SEBI/NPCI-mapped runtime observations")
    dyn_parser.add_argument("--rooted", action="store_true", help="Opt in to su-assisted sandbox & process memory inspection on authorized rooted test devices")
    dyn_parser.add_argument("--regulatory-emulator-call", action="store_true", help="Explicitly simulate an incoming call on an Android emulator only")
    dyn_parser.add_argument("--call-number", default="5550100", help="Synthetic emulator caller number for --regulatory-emulator-call")
    dyn_parser.add_argument("--official-installer", action="append", default=[], help="Approved installer package name for DYN-REG-05; repeatable; no default is assumed")

    # 3. Batch CI/CD Scan Subcommand
    batch_parser = subparsers.add_parser("batch", help="Scan a directory or multiple APKs for CI/CD pipelines")
    batch_parser.add_argument("--dir", help="Directory containing APK files")
    batch_parser.add_argument("--apk", action="append", default=[], help="APK file path (repeatable)")
    batch_parser.add_argument("--out-dir", default="tir_batch_reports", help="Directory for per-APK and summary reports")
    batch_parser.add_argument("--format", choices=("json", "sarif", "csv", "html"), default="json", help="Per-APK output format")
    batch_parser.add_argument("--profile", choices=("quick", "standard", "deep", "regulatory"), default="standard")
    batch_parser.add_argument("--fail-on", choices=("low", "medium", "high", "critical"), help="Return exit code 2 if any scanned APK meets/exceeds threshold")
    batch_parser.add_argument("--redact", action="store_true")

    # 4. SBOM Export Subcommand
    sbom_parser = subparsers.add_parser("sbom", help="Generate CycloneDX or SPDX SBOM from an APK")
    sbom_parser.add_argument("--apk", required=True, help="Target APK path")
    sbom_parser.add_argument("--format", choices=("cyclonedx", "spdx"), default="cyclonedx")
    sbom_parser.add_argument("--output", default="sbom.json")
    sbom_parser.add_argument("--online-cve", action="store_true", help="Opt in to checking versioned Maven dependencies against OSV.dev")

    # 5. API Security Subcommand
    api_parser = subparsers.add_parser("api-test", help="Assess OpenAPI specs, JWTs, and authorized test API endpoints")
    api_parser.add_argument("--openapi", help="Path to OpenAPI/Swagger JSON or YAML spec")
    api_parser.add_argument("--jwt", help="JWT string to inspect offline")
    api_parser.add_argument("--config", help="Authorized API test config JSON (base_url, test_accounts, bola_checks, bfla_checks)")
    api_parser.add_argument("--output", default="api_report.json")
    api_parser.add_argument("--format", choices=("json", "sarif", "csv", "html"), default="json")
    api_parser.add_argument("--redact", action="store_true")

    # 6. Business Logic Template & Evaluation Subcommands
    lt_parser = subparsers.add_parser("logic-template", help="Generate structured Business Logic test workflow JSON")
    lt_parser.add_argument("--output", default="business_logic_workflow.json")

    le_parser = subparsers.add_parser("logic-eval", help="Evaluate recorded Business Logic workflow JSON into findings")
    le_parser.add_argument("--input", required=True, help="Completed workflow JSON path")
    le_parser.add_argument("--output", default="business_logic_report.html")
    le_parser.add_argument("--format", choices=("html", "pdf", "json", "sarif", "csv"), default="html")

    # 7. Validation Status Update Subcommand
    val_parser = subparsers.add_parser("validate", help="Update finding validation status in a saved AuditSession JSON")
    val_parser.add_argument("--session", required=True, help="Input AuditSession JSON path")
    val_parser.add_argument("--check-id", required=True, help="Check ID to update")
    val_parser.add_argument("--status", required=True, choices=[s.value for s in ValidationStatus], help="New validation status")
    val_parser.add_argument("--note", help="Analyst validation note")
    val_parser.add_argument("--component", help="Optional affected_component filter")
    val_parser.add_argument("--output", help="Output AuditSession JSON path (defaults to overwriting input)")

    # 8. Central Test Case Library & Coverage Matrix
    cov_parser = subparsers.add_parser("coverage", help="Export the central test-case library and workspace coverage matrix")
    cov_parser.add_argument("--session", help="Optional AuditSession JSON to compute executed coverage against")
    cov_parser.add_argument("--output", default="coverage_matrix.json")

    # 9. OpenAPI Skeleton & Draft API Config Generator
    apigen_parser = subparsers.add_parser("api-gen", help="Generate OpenAPI 3.0.3 skeleton and draft api_test_config.json from APK, mitmproxy, or Burp XML")
    apigen_parser.add_argument("--apk", help="Optional APK path for static/framework endpoint extraction")
    apigen_parser.add_argument("--mitm-flows", help="Optional mitmproxy JSONL capture")
    apigen_parser.add_argument("--burp-xml", help="Optional Burp Suite XML items export")
    apigen_parser.add_argument("--package", default="com.example.app", help="Package/app title")
    apigen_parser.add_argument("--openapi-out", default="discovered_openapi.json")
    apigen_parser.add_argument("--config-out", default="draft_api_test_config.json")

    # 10. Third-Party Workflow Integration Exporter
    exp_parser = subparsers.add_parser("export-integration", help="Export a saved AuditSession JSON to DefectDojo, Jira, or MobSF JSON")
    exp_parser.add_argument("--session", required=True, help="Saved AuditSession JSON path")
    exp_parser.add_argument("--target", required=True, choices=("defectdojo", "jira", "mobsf"))
    exp_parser.add_argument("--output", required=True)
    exp_parser.add_argument("--jira-project", default="SEC")

    args = parser.parse_args()
    if args.command == "dynamic" and args.regulatory_emulator_call and not args.regulatory_checks:
        parser.error("--regulatory-emulator-call requires --regulatory-checks")

    if args.command == "scan":
        _handle_static_scan(args)
    elif args.command == "dynamic":
        _handle_dynamic_scan(args)
    elif args.command == "batch":
        _handle_batch_scan(args)
    elif args.command == "sbom":
        _handle_sbom(args)
    elif args.command == "api-test":
        _handle_api_test(args)
    elif args.command == "logic-template":
        BusinessLogicEngine.generate_workflow_template(args.output)
        print(f"[+] Business logic workflow template written: {os.path.abspath(args.output)}")
    elif args.command == "logic-eval":
        _handle_logic_eval(args)
    elif args.command == "validate":
        _handle_validate(args)
    elif args.command == "coverage":
        _handle_coverage(args)
    elif args.command == "api-gen":
        _handle_api_gen(args)
    elif args.command == "export-integration":
        _handle_export_integration(args)
    else:
        parser.print_help()
        sys.exit(1)


def _handle_static_scan(args):
    target_input = os.path.abspath(args.apk)
    output_path = os.path.abspath(args.output)

    if not os.path.exists(target_input):
        print(f"[!] Error: Target APK/bundle not found at: {target_input}")
        sys.exit(1)

    with tempfile.TemporaryDirectory(prefix="tir-intake-") as tmp_dir:
        intake = IntakeEngine(target_input)
        container = intake.resolve_container(temp_dir=tmp_dir)

        if container["package_type"] == "Android App Bundle (AAB)":
            aab_info = intake.inspect_aab()
            session = AuditSession(
                session_id=f"TIR-AAB-{datetime.date.today().strftime('%Y%m%d')}-001",
                target_apk=target_input,
                package_name=Path(target_input).stem,
                version_name="AAB Bundle",
                timestamp=datetime.datetime.now().strftime("%Y-%m-%d %H:%M:%S"),
                package_type=container["package_type"],
                sha256=aab_info["sha256"],
                sha512=aab_info["sha512"],
                native_libraries=aab_info["native_libraries"],
                network_security_configs=aab_info["network_security_configs"],
                signing_schemes=aab_info["signing_schemes"],
                completion_status="partial",
                assessment_profile=args.profile,
                findings=[],
            )
            ReportGenerator().export(session, output_path, args.format, args.baseline, redact=args.redact)
            print(f"[+] AAB container inspection complete (partial static scope): {output_path}")
            sys.exit(3)

        apk_path = container["primary_apk"]
        print(f"[*] Target APK: {apk_path} ({container['package_type']})")
        print(f"[*] Target Output: {output_path}")

        orchestrator = TIROrchestrator(
            apk_path=apk_path,
            profile=args.profile,
            online_cve=getattr(args, "online_cve", False),
            verify_cloud=getattr(args, "verify_cloud", False),
            verify_applinks=getattr(args, "verify_applinks", False),
        )
        print(f"[*] Running automated static checks (profile={args.profile}) across all 13 tabs + STA extensions...")
        findings = orchestrator.execute_all_automated()
        targets_path = orchestrator.write_dynamic_targets(args.targets_output)
        print(f"[+] Static-to-dynamic targets written: {targets_path}")
        if getattr(args, "openapi_output", None):
            OpenAPISkeletonGenerator.write_artifacts(
                orchestrator.metadata.get("package_name") or "Mobile App",
                orchestrator.discovered_api_endpoints,
                args.openapi_output,
                getattr(args, "api_config_output", None),
            )
            print(f"[+] Discovered OpenAPI skeleton written: {os.path.abspath(args.openapi_output)}")
        print(f"[+] Total static checks evaluated: {len(findings)}")

        session = AuditSession(
            session_id=f"TIR-{datetime.date.today().strftime('%Y%m%d')}-001",
            target_apk=target_input,
            package_name=orchestrator.metadata.get("package_name", "Unknown"),
            version_name=orchestrator.metadata.get("version_name", "1.0"),
            timestamp=datetime.datetime.now().strftime("%Y-%m-%d %H:%M:%S"),
            package_type=container["package_type"],
            split_apks=container["split_apks"],
            assessment_profile=args.profile,
            command_line=" ".join(sys.argv),
            framework_detected=orchestrator.framework_info.get("primary_framework"),
            static_confidence=getattr(orchestrator.obfuscation_scanner, "static_confidence", "High"),
            evidence_chain_root=orchestrator.evidence_chain_root,
            findings=findings,
        )

        history_entries = append_assessment_history(args.history, session) if args.history else []
        if args.session_out:
            save_session(session, args.session_out)

        if args.format in ("json", "sarif", "csv"):
            export_findings(findings, output_path, args.format, args.baseline, redact=args.redact)
        elif args.format == "html":
            orchestrator.generate_pdf_report(
                session,
                output_pdf_path=os.path.splitext(output_path)[0] + ".html",
                redact=args.redact,
                baseline_path=args.baseline,
                history_entries=history_entries,
            )
        else:
            orchestrator.generate_pdf_report(
                session,
                output_pdf_path=output_path,
                redact=args.redact,
                baseline_path=args.baseline,
                history_entries=history_entries,
            )

        if _should_fail_ci(findings, args.fail_on):
            sys.exit(2)


def _handle_dynamic_scan(args):
    validate_package_name(args.package)
    adb = ADBBridge()
    devices = adb.get_connected_devices()

    if not devices:
        print("[!] Error: No connected ADB devices or emulators found.")
        sys.exit(1)

    device_id = args.device or devices[0]
    print(f"[*] Attached Device: {device_id}")
    print(f"[*] Target Package: {args.package}")

    compat_matrix = DeviceCompatibilityMatrix(device_id=device_id).probe()

    static_findings = []
    targets_data = {}
    static_orchestrator = None
    if args.apk:
        apk_path = os.path.abspath(args.apk)
        if not os.path.isfile(apk_path):
            print(f"[!] Error: APK file not found: {apk_path}")
            sys.exit(2)
        print("[*] Running static analysis to seed and correlate this dynamic audit...")
        static_orchestrator = TIROrchestrator(apk_path=apk_path)
        if static_orchestrator.metadata.get("package_name") != args.package:
            print("[!] APK package name does not match --package.")
            sys.exit(2)
        static_findings = static_orchestrator.execute_all_automated()
        targets_data = static_orchestrator.dynamic_targets
    if args.targets:
        try:
            with open(args.targets, "r", encoding="utf-8") as stream:
                targets_data = json.load(stream)
            if not isinstance(targets_data, dict) or targets_data.get("schema_version") != 1:
                raise ValueError("Unsupported dynamic target schema")
            if targets_data.get("package_name") and targets_data["package_name"] != args.package:
                raise ValueError("Dynamic target package does not match --package")
        except (OSError, json.JSONDecodeError, ValueError) as exc:
            print(f"[!] Could not load dynamic targets: {exc}")
            sys.exit(2)

    all_dynamic_findings = []
    watcher = LogcatWatcher(device_id=device_id)
    watcher.start(package_name=args.package)
    frida_observer = (
        FridaTLSObserver(
            args.package,
            device_id=device_id,
            script_name="runtime_observer.js" if args.frida_runtime else "tls_observer.js",
        )
        if (args.frida_tls or args.frida_runtime)
        else None
    )

    # 1. Device Environment & Root Security Testing (ROT-019 to ROT-026)
    print("[*] Auditing environment, permissions, and debugging interfaces (ROT-*)...")
    root_engine = RootEnvironmentEngine(package_name=args.package, device_id=device_id)
    try:
        root_findings = root_engine.audit_environment()
        all_dynamic_findings.extend(root_findings)
        print(f"[+] Root/Environment checks complete: {len(root_findings)} checks evaluated.")
    except Exception as e:
        print(f"[!] Root/Environment audit notice: {e}")

    # 1.1 Device Root & Data Isolation Checks (ROT-021, ROT-022, ROT-023, ROT-026)
    print("[*] Auditing root detection, bypass resistance, and data extraction (Batch 2)...")
    isolation_engine = RootIsolationEngine(package_name=args.package, device_id=device_id, use_root=getattr(args, "rooted", False))
    try:
        isolation_findings = isolation_engine.audit_all_batch2(main_activity=args.activity)
        all_dynamic_findings.extend(isolation_findings)
        print(f"[+] Root & data isolation checks complete: {len(isolation_findings)} checks evaluated.")
    except Exception as e:
        print(f"[!] Root isolation audit notice: {e}")

    # 2. Automated Application Sandbox Storage Audit (Tab 02)
    print("[*] Inspecting application sandbox storage (/data/data/)...")
    storage_scanner = StorageEngine(adb, package_name=args.package, device_id=device_id, use_root=getattr(args, "rooted", False))
    try:
        pref_findings = storage_scanner.execute_stor_01()
        db_findings = storage_scanner.execute_stor_02()
        cache_findings = storage_scanner.execute_stor_03_cache_and_files()
        all_dynamic_findings.extend(pref_findings)
        all_dynamic_findings.extend(db_findings)
        all_dynamic_findings.extend(cache_findings)
        print(f"[+] Sandbox inspection complete: {len(pref_findings)} SharedPreferences, {len(db_findings)} DB, {len(cache_findings)} cache/file issues.")
    except Exception as e:
        print(f"[!] Sandbox check notice: Could not inspect sandbox directly ({e}).")

    # 3. Runtime Behavior & UI Protection Testing (DYN-029, DYN-030)
    print("[*] Evaluating runtime clipboard and component protections (DYN-*)...")
    behavior_engine = RuntimeBehaviorEngine(package_name=args.package, device_id=device_id)
    activities_to_test = []
    try:
        clip_finding = behavior_engine.audit_dyn_029_clipboard_leakage()
        all_dynamic_findings.append(clip_finding)
        if args.activity:
            activities_to_test = [args.activity]
        else:
            activities_to_test = behavior_engine.discover_exported_activities() or ["MainActivity"]
        for act in activities_to_test:
            all_dynamic_findings.append(behavior_engine.audit_dyn_030_screenshot_protection(act))
    except Exception as e:
        print(f"[!] Runtime behavior test notice: {e}")

    if frida_observer:
        print("[*] Attaching optional Frida observer...")
        frida_observer.start()

    if args.deep_link:
        print("[*] Invoking analyst-supplied manifest-seeded deep links...")
        deep_link_engine = DeepLinkRuntimeEngine(package_name=args.package, device_id=device_id)
        declared_links = targets_data.get("deep_links", [])
        all_dynamic_findings.extend(
            deep_link_engine.invoke(uri, declared_links) for uri in args.deep_link
        )

    # 4. Automated Component Discovery & Resilience Audit (DYN-031, DYN-032)
    print("[*] Auditing exported component launch resilience and parameter parsing...")
    comp_engine = ComponentAuditEngine(package_name=args.package, device_id=device_id)
    try:
        seeded_components = (targets_data.get("components") or None) if args.probe_ipc else None
        comp_findings = comp_engine.audit_exported_components(targets=seeded_components)
        all_dynamic_findings.extend(comp_findings)
        print(f"[+] Component resilience audit complete: {len(comp_findings)} check(s) evaluated.")
    except Exception as e:
        print(f"[!] Component resilience notice: {e}")

    # 5. Dynamic & Runtime Verification Suite (Batch 3)
    print("[*] Executing runtime verification suite (Batch 3)...")
    verification_engine = RuntimeVerificationEngine(package_name=args.package, device_id=device_id)
    try:
        batch3_findings = verification_engine.audit_all_batch3(discovered_activities=activities_to_test or None)
        all_dynamic_findings.extend(batch3_findings)
        print(f"[+] Runtime verification complete: {len(batch3_findings)} checks evaluated.")
    except Exception as e:
        print(f"[!] Runtime verification notice: {e}")

    # 6. Modular read-only device-side shell checks + expanded runtime inspection
    print("[*] Running modular runtime process, UID, service, and package-flag checks...")
    shell_engine = ShellTestEngine(package_name=args.package, device_id=device_id)
    try:
        shell_findings = shell_engine.audit_all()
        all_dynamic_findings.extend(shell_findings)
        print(f"[+] Shell checks complete: {len(shell_findings)} result(s).")
    except Exception as e:
        print(f"[!] Shell checks notice: {e}")

    try:
        all_dynamic_findings.extend(RuntimeInspectionEngine(args.package, device_id=device_id).audit())
    except Exception as e:
        print(f"[!] Runtime inspection notice: {e}")

    if args.explore:
        print("[*] Running opted-in bounded UI exploration and file-system diff...")
        try:
            coverage_engine = RuntimeCoverageEngine(package_name=args.package, device_id=device_id)
            coverage_findings = coverage_engine.explore(max_actions=args.max_ui_actions)
            all_dynamic_findings.extend(coverage_findings)
            print(f"[+] UI exploration complete: {len(coverage_findings)} coverage result(s).")
        except Exception as e:
            print(f"[!] UI exploration notice: {e}")

    print(f"[*] Live Logcat monitoring continues for {args.duration}s...")
    print("[*] Perform user actions on the device now...")
    try:
        for remaining in range(args.duration, 0, -5):
            print(f"    ... {remaining}s remaining ...")
            time.sleep(5)
    except KeyboardInterrupt:
        print("\n[*] Interrupted by analyst.")

    log_findings = watcher.stop()
    all_dynamic_findings.extend(log_findings)
    print(f"[+] Log monitoring finished: Captured {len(log_findings)} log findings.")

    if frida_observer:
        all_dynamic_findings.append(frida_observer.stop())
    if args.mitm_flows:
        print("[*] Reviewing metadata-only proxy flow export...")
        all_dynamic_findings.extend(NetworkCaptureEngine(args.mitm_flows, device_id=device_id).audit())

    if args.regulatory_checks:
        print("[*] Running read-only regulatory runtime observations...")
        regulatory_runtime = IndianRegulatoryRuntimeEngine(args.package, device_id=device_id)
        all_dynamic_findings.extend(regulatory_runtime.audit(official_installers=args.official_installer))
        if args.regulatory_emulator_call:
            all_dynamic_findings.append(regulatory_runtime.simulate_emulator_call(args.call_number))

    # Merge overlapping DYN-035 database probes by normalized path.
    storage_rows = {}
    other_rows = []
    for finding in all_dynamic_findings:
        if finding.check_id != "DYN-035":
            other_rows.append(finding)
            continue
        target = (finding.affected_component or finding.title).lower().rstrip("/")
        prior = storage_rows.get(target)
        if prior is None:
            storage_rows[target] = finding
        elif prior.status != CheckStatus.FAIL and finding.status == CheckStatus.FAIL:
            storage_rows[target] = finding
    all_dynamic_findings = other_rows + list(storage_rows.values())

    dynamic_findings = [
        item.model_copy(update={"coverage": {**item.coverage, "device": device_id}})
        for item in all_dynamic_findings
    ]
    if static_findings:
        all_findings = correlate_findings(static_findings, dynamic_findings)
    else:
        all_findings = enrich_findings(dynamic_findings)
        all_findings = [
            item.model_copy(update={
                "analysis_type": AnalysisType.DYNAMIC,
                "verification_status": VerificationStatus.DYNAMICALLY_CONFIRMED
                if item.status == CheckStatus.FAIL else VerificationStatus.NOT_OBSERVED
                if item.status == CheckStatus.PASS else VerificationStatus.UNVERIFIED,
                "confidence_score": 0.95 if item.status == CheckStatus.FAIL and item.evidence else 0.7 if item.status == CheckStatus.PASS else 0.5,
            })
            for item in all_findings
        ]

    all_findings = classify_findings_lifecycle(enrich_regulatory_findings(all_findings))

    session = AuditSession(
        session_id=f"TIR-DYN-{datetime.date.today().strftime('%Y%m%d')}-001",
        target_apk=args.apk or "Runtime Device Target",
        package_name=args.package,
        version_name="Dynamic Run",
        timestamp=datetime.datetime.now().strftime("%Y-%m-%d %H:%M:%S"),
        findings=all_findings,
        device_compatibility=compat_matrix,
    )
    if not static_orchestrator:
        from reporting.runtime_metadata import collect_installed_metadata
        runtime_meta = collect_installed_metadata(args.package, device_id)
        for field, value in runtime_meta.items():
            setattr(session, field, value)

    if args.format in ("json", "sarif", "csv"):
        export_findings(all_findings, args.output, args.format, args.baseline, redact=args.redact)
    elif static_orchestrator:
        static_orchestrator.generate_pdf_report(session, output_pdf_path=os.path.abspath(args.output), redact=args.redact)
    else:
        ReportGenerator().export(session, args.output, args.format, args.baseline, redact=args.redact)

    if args.session_out:
        save_session(session, args.session_out)
    print(f"[+] Dynamic audit report generated: {os.path.abspath(args.output)}")
    if _should_fail_ci(all_findings, args.fail_on):
        sys.exit(2)


def _handle_batch_scan(args):
    apk_paths = [os.path.abspath(p) for p in args.apk]
    if args.dir:
        dir_path = Path(args.dir).resolve()
        if not dir_path.is_dir():
            print(f"[!] Directory not found: {dir_path}")
            sys.exit(1)
        apk_paths.extend(str(p) for p in sorted(dir_path.glob("*.apk")))
    apk_paths = sorted(set(apk_paths))
    if not apk_paths:
        print("[!] No APK targets provided for batch scan.")
        sys.exit(1)

    out_dir = Path(args.out_dir).resolve()
    out_dir.mkdir(parents=True, exist_ok=True)
    summary = []
    any_threshold_hit = False
    had_failures = False

    for apk_file in apk_paths:
        stem = Path(apk_file).stem
        ext = args.format
        report_path = out_dir / f"{stem}.{ext}"
        try:
            orch = TIROrchestrator(apk_path=apk_file, profile=args.profile)
            findings = orch.execute_all_automated()
            session = AuditSession(
                session_id=f"TIR-BATCH-{stem}",
                target_apk=apk_file,
                package_name=orch.metadata.get("package_name"),
                version_name=orch.metadata.get("version_name"),
                timestamp=datetime.datetime.now().strftime("%Y-%m-%d %H:%M:%S"),
                assessment_profile=args.profile,
                findings=findings,
            )
            if args.format == "html":
                orch.generate_pdf_report(session, str(report_path), redact=args.redact)
            else:
                export_findings(findings, str(report_path), args.format, redact=args.redact)
            if _should_fail_ci(findings, args.fail_on):
                any_threshold_hit = True
            summary.append({
                "apk": apk_file,
                "package": session.package_name,
                "status": "completed",
                "findings": len(findings),
                "report": str(report_path),
            })
        except Exception as exc:
            had_failures = True
            summary.append({"apk": apk_file, "status": "failed", "error": str(exc)})

    summary_path = out_dir / "batch_summary.json"
    summary_path.write_text(json.dumps({"results": summary}, indent=2) + "\n", encoding="utf-8")
    print(f"[+] Batch summary written: {summary_path}")
    if had_failures:
        sys.exit(3 if any(r["status"] == "completed" for r in summary) else 1)
    if any_threshold_hit:
        sys.exit(2)


def _handle_sbom(args):
    apk_path = os.path.abspath(args.apk)
    orch = TIROrchestrator(apk_path=apk_path)
    sc = SupplyChainEngine(apk_path)
    pkg = orch.metadata.get("package_name") or "unknown"
    ver = orch.metadata.get("version_name") or "unknown"
    if args.format == "cyclonedx":
        out = sc.export_cyclonedx(pkg, pkg, ver, args.output)
    else:
        out = sc.export_spdx(pkg, pkg, ver, args.output)
    print(f"[+] {args.format.upper()} SBOM written: {out}")


def _handle_api_test(args):
    engine = APISecurityEngine()
    findings = []
    if args.openapi:
        findings.extend(engine.audit_openapi_spec(args.openapi))
    if args.jwt:
        findings.extend(engine.analyze_jwt(args.jwt))
    if args.config:
        cfg = json.loads(Path(args.config).read_text(encoding="utf-8"))
        findings.extend(engine.audit_authorized_endpoints(cfg))

    findings = classify_findings_lifecycle(enrich_findings(findings))
    session = AuditSession(
        session_id=f"TIR-API-{datetime.date.today().strftime('%Y%m%d')}-001",
        target_apk=args.openapi or args.config or "API Assessment Target",
        package_name="api-assessment",
        version_name="N/A",
        timestamp=datetime.datetime.now().strftime("%Y-%m-%d %H:%M:%S"),
        findings=findings,
    )
    out = ReportGenerator().export(session, args.output, args.format, redact=args.redact)
    print(f"[+] API assessment report written: {out}")


def _handle_logic_eval(args):
    findings = classify_findings_lifecycle(BusinessLogicEngine.evaluate_workflow_results(args.input))
    session = AuditSession(
        session_id=f"TIR-LOGIC-{datetime.date.today().strftime('%Y%m%d')}-001",
        target_apk=os.path.abspath(args.input),
        package_name="business-logic-assessment",
        version_name="N/A",
        timestamp=datetime.datetime.now().strftime("%Y-%m-%d %H:%M:%S"),
        findings=findings,
    )
    out = ReportGenerator().export(session, args.output, args.format)
    print(f"[+] Business logic report written: {out}")


def _handle_validate(args):
    session = load_session(args.session)
    new_status = ValidationStatus(args.status)
    updated, count = update_finding_validation(
        session.findings,
        check_id=args.check_id,
        new_status=new_status,
        analyst_note=args.note,
        affected_component=args.component,
    )
    session = session.model_copy(update={"findings": updated})
    out_path = args.output or args.session
    save_session(session, out_path)
    print(f"[+] Updated {count} finding(s) for {args.check_id} -> {new_status.value} in {os.path.abspath(out_path)}")


def _handle_coverage(args):
    findings = load_session(args.session).findings if args.session else []
    payload = {
        "test_cases": get_central_test_case_library(),
        "workspace_coverage_matrix": compute_workspace_coverage_matrix(findings),
    }
    out = Path(args.output).resolve()
    out.parent.mkdir(parents=True, exist_ok=True)
    out.write_text(json.dumps(payload, indent=2) + "\n", encoding="utf-8")
    print(f"[+] Coverage matrix written: {out}")


def _handle_api_gen(args):
    endpoints = []
    if args.apk:
        endpoints.extend(OpenAPISkeletonGenerator.extract_from_apk(os.path.abspath(args.apk)))
    if args.mitm_flows:
        endpoints.extend(OpenAPISkeletonGenerator.extract_from_mitm_jsonl(args.mitm_flows))
    if args.burp_xml:
        endpoints.extend(import_burp_xml_endpoints(args.burp_xml))
    written = OpenAPISkeletonGenerator.write_artifacts(
        args.package,
        endpoints,
        args.openapi_out,
        args.config_out,
    )
    print(f"[+] Generated OpenAPI & API config artifacts: {written}")


def _handle_export_integration(args):
    session = load_session(args.session)
    if args.target == "defectdojo":
        out = export_defectdojo_json(session, args.output)
    elif args.target == "jira":
        out = export_jira_issues_json(session, args.output, project_key=args.jira_project)
    else:
        out = export_mobsf_summary(session, args.output)
    print(f"[+] Exported {args.target} integration payload: {out}")


if __name__ == "__main__":
    main()
