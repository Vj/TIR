# core/orchestrator.py
import os
import json
import datetime
from typing import List, Dict, Any
from jinja2 import Environment, FileSystemLoader, select_autoescape

from core.models import Finding, CheckStatus, Severity, AuditSession
from core.attribution import enrich_attribution_and_cvss
from core.standards import enrich_findings
from core.regulatory import enrich_regulatory_findings, build_regulatory_summary, load_regulatory_catalog
from core.validation import classify_findings_lifecycle
from core.test_cases import compute_workspace_coverage_matrix
from core.security import compute_evidence_hash_chain, redact_findings, validate_zip_archive_safety
from engines.api.openapi_generator import OpenAPISkeletonGenerator
from engines.static.recon_engine import ReconEngine
from engines.static.crypto_auth_engine import CryptoAuthEngine
from engines.static.network_platform_engine import NetworkPlatformEngine
from engines.static.code_resilience_engine import CodeResilienceEngine
from engines.static.privacy_engine import PrivacyEngine
from engines.static.supply_logging_engine import SupplyChainLoggingEngine
from engines.static.asset_file_engine import AssetFileEngine
from engines.static.component_backup_engine import ComponentBackupEngine
from engines.static.network_advanced_engine import AdvancedNetworkEngine
from engines.static.obfuscation_engine import ObfuscationEngine
from engines.static.advanced_threat_engine import AdvancedThreatEngine
from engines.static.advanced_static_engine import AdvancedStaticEngine

# New extractors & enhanced static engines
from engines.static.metadata_extractor import APKMetadataExtractor
from engines.static.permission_engine import PermissionAnalyzer
from engines.static.modern_android_engine import ModernAndroidAnalysisEngine
from engines.static.indian_regulatory_engine import IndianRegulatoryStaticEngine
from engines.static.intake_engine import IntakeEngine
from engines.static.framework_engine import FrameworkEngine
from engines.static.manifest_audit_engine import ManifestAuditEngine
from engines.static.dex_analyzer import DexAnalyzer
from engines.static.secrets_engine import CloudSecretsEngine
from engines.static.supply_chain_engine import SupplyChainEngine


class TIROrchestrator:
    def __init__(
        self,
        apk_path: str,
        template_dir: str = None,
        profile: str = "standard",
        online_cve: bool = False,
        verify_cloud: bool = False,
        verify_applinks: bool = False,
    ):
        self.apk_path = apk_path
        self.profile = profile
        self.online_cve = online_cve
        self.verify_cloud = verify_cloud
        self.verify_applinks = verify_applinks
        validate_zip_archive_safety(apk_path)
        
        # Resolve absolute template path relative to project root
        if template_dir is None:
            base_dir = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
            self.template_dir = os.path.join(base_dir, "reporting", "templates")
        else:
            self.template_dir = template_dir

        self.env = Environment(
            loader=FileSystemLoader(self.template_dir),
            autoescape=select_autoescape(["html", "xml"]),
        )
        
        # Initialize native static engines
        self.recon = ReconEngine(apk_path)
        self.metadata = self.recon.execute_recon_01()
        self.manifest_flags = self.recon.execute_recon_02()
        manifest_str = self.recon.get_manifest_string()
        
        self.crypto_auth = CryptoAuthEngine(apk_path)
        self.net_plat = NetworkPlatformEngine(apk_path)
        self.code_resil = CodeResilienceEngine(apk_path)
        self.privacy = PrivacyEngine(apk_path, self.metadata.get("permissions", []), self.metadata.get("target_sdk"))
        self.supply_logs = SupplyChainLoggingEngine(apk_path)
        self.asset_scanner = AssetFileEngine(apk_path)
        self.component_backup = ComponentBackupEngine(apk_path, manifest_str)
        self.adv_net_scanner = AdvancedNetworkEngine(apk_path)
        self.obfuscation_scanner = ObfuscationEngine(apk_path, self.metadata.get("package_name", ""))
        self.advanced_threats = AdvancedThreatEngine(apk_path, manifest_str)
        self.advanced_static = AdvancedStaticEngine(
            apk_path, 
            manifest_str, 
            declared_permissions=self.metadata.get("permissions", [])
        )

        # Extended metadata, permission, manifest, DEX, and supply-chain analyzers
        self.meta_extractor = APKMetadataExtractor(apk_path)
        self.perm_analyzer = PermissionAnalyzer(manifest_str)
        self.modern_android = ModernAndroidAnalysisEngine(apk_path)
        self.indian_regulatory = IndianRegulatoryStaticEngine(apk_path)
        self.manifest_audit = ManifestAuditEngine(apk_path, manifest_str)
        self.dex_analyzer = DexAnalyzer(apk_path)
        self.supply_chain = SupplyChainEngine(apk_path)
        self.framework_engine = FrameworkEngine(apk_path)
        self.cloud_secrets = CloudSecretsEngine(apk_path)
        self.dynamic_targets: Dict[str, Any] = {}
        self.intake_inventory: Dict[str, Any] = {}
        self.framework_info: Dict[str, Any] = {}
        self.discovered_api_endpoints: List[Dict[str, str]] = []
        self.evidence_chain_root: Optional[str] = None

    @staticmethod
    def deduplicate_findings(findings: List[Finding]) -> List[Finding]:
        """Deduplicates findings based on Check ID, title, and target location snippet."""
        unique: Dict[tuple, Finding] = {}
        for f in findings:
            bridge_match = "addjavascriptinterface" in (f.evidence or "").lower() or "javascript interface" in f.title.lower()
            key = ("webview-bridge",) if bridge_match else (f.check_id, f.title.strip(), (f.evidence[:80] if f.evidence else ""))
            if key not in unique or (bridge_match and f.check_id == "STA-024"):
                unique[key] = f
        return list(unique.values())

    def execute_all_automated(self) -> List[Finding]:
        """Runs the standalone automated static analysis pipeline across all 13 tabs."""
        findings: List[Finding] = []

        # ==========================================
        # Tab 01: Setup, Recon & Permissions
        # ==========================================
        if self.manifest_flags.get("debuggable"):
            findings.append(Finding(
                check_id="AND-RECON-02",
                title="Application is Marked Debuggable",
                category="Information Gathering and Static Setup",
                tab_index=1,
                severity=Severity.HIGH,
                status=CheckStatus.FAIL,
                description="android:debuggable is set to true in AndroidManifest.xml.",
                evidence="android:debuggable='true'",
                remediation="Set android:debuggable='false' in release builds."
            ))
            
        for sec in self.recon.execute_recon_04():
            findings.append(Finding(
                check_id="AND-RECON-04",
                title=f"Hardcoded Secret Found: {sec['type']}",
                category="Information Gathering and Static Setup",
                tab_index=1,
                severity=Severity.HIGH,
                status=CheckStatus.FAIL,
                description=f"Potential embedded secret pattern identified in {sec['file']}.",
                evidence=sec['match'],
                remediation="Store secrets externally or fetch dynamically via authenticated APIs."
            ))

        permissions = self.metadata.get("permissions", [])
        if permissions:
            findings.append(Finding(
                check_id="STA-035",
                title=f"Declared Application Permissions Inventory ({len(permissions)} Found)",
                category="Information Gathering and Static Setup",
                tab_index=1,
                severity=Severity.INFO,
                status=CheckStatus.PASS,
                description="Inventory of all permissions declared in AndroidManifest.xml.",
                evidence="\n".join(f"- {p}" for p in permissions),
                remediation=None
            ))

        # ==========================================
        # Asset, Resources & Sensitive File Checks
        # ==========================================
        findings.extend(self.asset_scanner.audit_assets_and_resources())

        # ==========================================
        # Tab 02: Storage & Backup Rules
        # ==========================================
        findings.extend(self.component_backup.audit_backup_configurations())

        # ==========================================
        # Tab 03 & 04: Cryptography & Authentication
        # ==========================================
        findings.extend(self.crypto_auth.audit_tab03_crypto())
        findings.extend(self.crypto_auth.audit_tab04_auth())

        # ==========================================
        # Tab 05 & 06: Network & Platform Components
        # ==========================================
        findings.extend(self.net_plat.audit_tab05_network())
        findings.extend(self.adv_net_scanner.audit_network_security_xml())
        manifest_str = self.recon.get_manifest_string()
        findings.extend(self.net_plat.audit_tab06_platform(manifest_str))
        findings.extend(self.component_backup.audit_exported_components())

        # ==========================================
        # Tab 07 & 08: Code Quality & Binary Resilience
        # ==========================================
        findings.extend(self.code_resil.audit_tab07_code())
        findings.extend(self.code_resil.audit_tab08_resilience())
        findings.extend(self.obfuscation_scanner.audit_code_obfuscation())

        # ==========================================
        # Tab 09: Privacy & Sensitive Permissions
        # ==========================================
        findings.extend(self.privacy.audit_tab09_privacy())

        dangerous_perms = [
            "android.permission.READ_EXTERNAL_STORAGE",
            "android.permission.WRITE_EXTERNAL_STORAGE",
            "android.permission.ACCESS_FINE_LOCATION",
            "android.permission.ACCESS_COARSE_LOCATION",
            "android.permission.ACCESS_BACKGROUND_LOCATION",
            "android.permission.CAMERA",
            "android.permission.RECORD_AUDIO",
            "android.permission.READ_PHONE_STATE",
            "android.permission.READ_CONTACTS",
            "android.permission.READ_CALL_LOG",
            "android.permission.READ_SMS",
            "android.permission.SEND_SMS",
            "android.permission.RECEIVE_SMS"
        ]
        active_dangerous = [p for p in permissions if p in dangerous_perms]
        if active_dangerous:
            findings.append(Finding(
                check_id="AND-PRIV-01",
                title=f"Dangerous Android Permissions Declared ({len(active_dangerous)})",
                category="MASVS-PRIVACY",
                tab_index=9,
                severity=Severity.MEDIUM,
                status=CheckStatus.NEEDS_REVIEW,
                description="The application declares runtime permissions that grant access to sensitive hardware or user data.",
                evidence="Dangerous permissions requested:\n" + "\n".join(f"- {p}" for p in active_dangerous),
                remediation="Apply the principle of least privilege. Remove unneeded permissions and rely on system pickers."
            ))

        # ==========================================
        # Tab 11, 12, 13: Backend, Supply Chain & Logging
        # ==========================================
        findings.extend(self.supply_logs.audit_tab11_api())
        findings.extend(self.supply_logs.audit_tab12_supply_chain())
        findings.extend(self.supply_logs.audit_tab13_logging())

        # ==========================================
        # Extended Emerging Threats & Static Cases
        # ==========================================
        findings.extend(self.advanced_threats.audit_all_advanced_threats())
        findings.extend(self.advanced_static.execute_all_additional_static())

        # Modern APK checks produce both findings and static-to-dynamic targets.
        modern_findings, self.dynamic_targets = self.modern_android.audit()
        findings.extend(modern_findings)
        findings.extend(self.indian_regulatory.audit())

        # Expanded manifest, DEX, framework, cloud/secrets, supply-chain CVE/tracker, and intake inventory checks
        fw_findings, self.framework_info = self.framework_engine.audit()
        findings.extend(fw_findings)
        raw_tsdk = self.metadata.get("target_sdk")
        tsdk_int = int(raw_tsdk) if str(raw_tsdk).isdigit() else None
        findings.extend(self.manifest_audit.audit(target_sdk=tsdk_int))
        if self.verify_applinks and self.dynamic_targets.get("deep_links"):
            findings.extend(ManifestAuditEngine.verify_app_links(self.dynamic_targets["deep_links"]))
        if self.profile != "quick":
            findings.extend(self.dex_analyzer.audit())
        findings.extend(self.cloud_secrets.audit(verify_cloud=self.verify_cloud))
        findings.extend(self.supply_chain.audit(online_cve=self.online_cve))

        self.dynamic_targets["framework"] = self.framework_info.get("frameworks", [])
        self.discovered_api_endpoints = (
            OpenAPISkeletonGenerator.extract_from_apk(self.apk_path)
            + self.framework_info.get("endpoints", [])
        )
        self.dynamic_targets["api_endpoints"] = self.discovered_api_endpoints[:200]

        self.intake_inventory = IntakeEngine.build_attack_surface_inventory(
            self.apk_path,
            manifest_str,
            self.metadata,
            self.dynamic_targets,
        )
        findings.extend(IntakeEngine.audit_intake_findings(self.intake_inventory))

        # Attach versioned OWASP & regulatory mappings, attribution, CVSS 4.0, validation lifecycle, and hash-chain.
        findings = enrich_findings(findings)
        findings = enrich_regulatory_findings(findings)
        findings = classify_findings_lifecycle(findings)
        findings = self.deduplicate_findings(findings)
        findings = enrich_attribution_and_cvss(findings, self.metadata.get("package_name"))
        findings, self.evidence_chain_root = compute_evidence_hash_chain(findings)
        return findings

    def write_dynamic_targets(self, output_path: str) -> str:
        """Write the static-to-dynamic handoff as a versioned JSON artifact."""
        output_path = os.path.abspath(output_path)
        os.makedirs(os.path.dirname(output_path) or ".", exist_ok=True)
        with open(output_path, "w", encoding="utf-8") as stream:
            json.dump(self.dynamic_targets, stream, indent=2, sort_keys=True)
            stream.write("\n")
        return output_path

    def generate_pdf_report(
        self,
        session: AuditSession,
        output_pdf_path: str,
        redact: bool = False,
        baseline_path: str = None,
        history_entries: list = None,
    ):
        """Populates APK metadata, certificate info, permissions, and renders to PDF/HTML."""
        template = self.env.get_template("report_base.html")

        # 1. Deduplicate session findings and optionally redact sensitive evidence
        session.findings = self.deduplicate_findings(session.findings)
        if redact:
            session.findings = redact_findings(session.findings)

        # 2. Extract and attach application metadata & certificate details
        meta_info = self.meta_extractor.extract_metadata()
        cert_info = meta_info.get("certificate", {})

        session.file_size = meta_info.get("file_size_human")
        session.sha256 = meta_info.get("sha256")
        session.sha512 = meta_info.get("sha512")
        session.signing_schemes = meta_info.get("signing_schemes", [])
        session.target_sdk = str(self.metadata.get("target_sdk", "N/A"))
        session.min_sdk = str(self.metadata.get("min_sdk", "N/A"))
        session.version_code = str(self.metadata.get("version_code", "1"))
        session.cert_status = cert_info.get("status", "Unverified")
        session.cert_fingerprint = cert_info.get("fingerprint_sha256", "N/A")
        session.cert_subject = cert_info.get("subject", "N/A")
        session.cert_issuer = cert_info.get("issuer", "N/A")
        session.cert_valid_from = cert_info.get("valid_from", "N/A")
        session.cert_valid_to = cert_info.get("valid_to", "N/A")
        session.debuggable = bool(self.manifest_flags.get("debuggable"))
        if self.framework_info:
            session.framework_detected = self.framework_info.get("primary_framework")
        session.static_confidence = getattr(self.obfuscation_scanner, "static_confidence", "High")
        if self.evidence_chain_root:
            session.evidence_chain_root = self.evidence_chain_root
        if self.intake_inventory:
            session.app_name = self.intake_inventory.get("app_name")
            session.exported_components = self.intake_inventory.get("exported_components", {})
            session.deep_links = self.intake_inventory.get("deep_links", [])
            session.native_libraries = self.intake_inventory.get("native_libraries", [])
            session.embedded_sdks = self.intake_inventory.get("embedded_sdks", [])
            session.network_security_configs = self.intake_inventory.get("network_security_configs", [])

        # 3. Extract and attach permissions inventory
        session.permissions = self.perm_analyzer.analyze_permissions()

        # 4. Compute accurate severity & validation metrics across all active findings
        counts = {"Total": len(session.findings), "Fail": 0, "Needs_Review": 0, "Pass": 0, "Critical": 0, "High": 0, "Medium": 0, "Low": 0, "Informational": 0}
        for f in session.findings:
            if f.status == CheckStatus.FAIL:
                counts["Fail"] += 1
                counts[f.severity.value] = counts.get(f.severity.value, 0) + 1
            elif f.status == CheckStatus.NEEDS_REVIEW:
                counts["Needs_Review"] += 1
                counts[f.severity.value] = counts.get(f.severity.value, 0) + 1
            elif f.status == CheckStatus.PASS:
                counts["Pass"] += 1

        coverage_matrix = compute_workspace_coverage_matrix(session.findings)
        session.coverage_summary = {
            "workspaces": coverage_matrix,
            "confirmed": sum(1 for f in session.findings if getattr(f.validation_status, "value", str(f.validation_status)) == "Confirmed"),
            "unvalidated": sum(1 for f in session.findings if getattr(f.validation_status, "value", str(f.validation_status)) != "Confirmed"),
        }

        # Compute Prioritized Remediation Roadmap
        roadmap = {
            "immediate": [f for f in session.findings if f.severity in (Severity.CRITICAL, Severity.HIGH) and f.status in (CheckStatus.FAIL, CheckStatus.NEEDS_REVIEW)],
            "short_term": [f for f in session.findings if f.status == CheckStatus.FAIL and f.severity == Severity.MEDIUM],
            "scheduled": [f for f in session.findings if (f.status == CheckStatus.NEEDS_REVIEW or f.severity == Severity.LOW) and not (f.status == CheckStatus.NEEDS_REVIEW and f.severity in (Severity.CRITICAL, Severity.HIGH))]
        }

        baseline_summary = None
        if baseline_path:
            from reporting.exporters import compare_baseline
            states, fixed = compare_baseline(session.findings, baseline_path)
            baseline_summary = {
                "new": sum(1 for v in states.values() if v == "New"),
                "regressed": sum(1 for v in states.values() if v == "Regressed"),
                "fixed": len(fixed) + sum(1 for v in states.values() if v == "Fixed"),
                "unchanged": sum(1 for v in states.values() if v == "Unchanged"),
            }

        html_content = template.render(
            session=session,
            counts=counts,
            roadmap=roadmap,
            coverage_matrix=coverage_matrix,
            baseline_summary=baseline_summary,
            history_entries=history_entries or [],
            regulatory_summary=build_regulatory_summary(session.findings),
            regulatory_disclaimer=load_regulatory_catalog().get("disclaimer"),
            tool_version=session.tool_version,
            date=datetime.datetime.now().strftime("%Y-%m-%d %H:%M:%S")
        )
        

        if output_pdf_path.lower().endswith(".html"):
            with open(output_pdf_path, "w", encoding="utf-8") as report_file:
                report_file.write(html_content)
            print(f"[+] HTML audit report generated: {output_pdf_path}")
            return

        try:
            from weasyprint import HTML
            HTML(string=html_content).write_pdf(output_pdf_path)
            print(f"[+] PDF report generated successfully: {output_pdf_path}")
        except (ImportError, OSError) as err:
            html_path = output_pdf_path.rsplit(".", 1)[0] + ".html"
            with open(html_path, "w", encoding="utf-8") as f:
                f.write(html_content)
            print(f"[!] WeasyPrint native GTK library not found ({err}).")
            print(f"[+] Generated standalone HTML audit report instead: {html_path}")