"""Expanded read-only runtime application inspection engine (Section 10.1)."""
from pathlib import Path
from typing import Dict, List, Optional

from core.models import AnalysisType, AutomationLevel, CheckStatus, Confidence, Finding, Severity
from core.security import safe_run_command, validate_device_serial, validate_package_name


class RuntimeInspectionEngine:
    """Collect runtime process UID, granted permissions, running services, and sandbox boundary state."""

    SCRIPT_PATH = Path(__file__).resolve().parents[2] / "scripts" / "dynamic" / "runtime_inspection.sh"

    def __init__(self, package_name: str, device_id: Optional[str] = None, adb_path: str = "adb", timeout: int = 15):
        self.package_name = validate_package_name(package_name)
        self.device_id = validate_device_serial(device_id)
        self.adb_path = adb_path
        self.timeout = timeout

    def audit(self) -> List[Finding]:
        try:
            script = self.SCRIPT_PATH.read_text(encoding="utf-8")
        except OSError as exc:
            return [Finding(
                check_id="DYN-RUNTIME-01",
                title="Runtime inspection script unavailable",
                category="Dynamic Runtime Analysis",
                tab_index=8,
                severity=Severity.INFO,
                status=CheckStatus.NEEDS_REVIEW,
                analysis_type=AnalysisType.DYNAMIC,
                automation_level=AutomationLevel.ASSISTED,
                description="Could not load scripts/dynamic/runtime_inspection.sh.",
                evidence=str(exc),
            )]

        cmd = [self.adb_path]
        if self.device_id:
            cmd.extend(["-s", self.device_id])
        cmd.extend(["shell", "sh", "-s", "--", self.package_name])

        try:
            res = safe_run_command(cmd, timeout=self.timeout, input_text=script)
        except Exception as exc:
            return [Finding(
                check_id="DYN-RUNTIME-01",
                title="Runtime inspection could not complete",
                category="Dynamic Runtime Analysis",
                tab_index=8,
                severity=Severity.INFO,
                status=CheckStatus.NEEDS_REVIEW,
                analysis_type=AnalysisType.DYNAMIC,
                automation_level=AutomationLevel.ASSISTED,
                description="ADB runtime inspection command failed or timed out.",
                evidence=str(exc)[:300],
            )]

        values: Dict[str, str] = {}
        for line in res.stdout.splitlines():
            if "=" in line:
                k, v = line.split("=", 1)
                values[k.strip()] = v.strip()

        findings: List[Finding] = []
        findings.append(Finding(
            check_id="DYN-RUNTIME-01",
            title="Runtime Process, UID & Service State Observed",
            category="MASVS-RESILIENCE",
            tab_index=8,
            severity=Severity.INFO,
            status=CheckStatus.PASS if values.get("RUNNING") == "true" else CheckStatus.NEEDS_REVIEW,
            analysis_type=AnalysisType.DYNAMIC,
            confidence=Confidence.MEDIUM,
            description=(
                "Collected runtime process identity, UID, running services, and granted permissions via ADB."
                if values.get("RUNNING") == "true"
                else "Application process was not running during runtime inspection; start the app for full live observation."
            ),
            evidence=(
                f"Package Installed: {values.get('PACKAGE_INSTALLED', 'unknown')}\n"
                f"Running: {values.get('RUNNING', 'false')} (PID={values.get('PID') or 'n/a'}, UID={values.get('UID') or 'n/a'})\n"
                f"Running Services: {values.get('RUNNING_SERVICES') or 'None observed'}\n"
                f"Granted Sensitive Permissions: {values.get('GRANTED_PERMS') or 'None observed'}"
            ),
        ))

        sandbox_access = values.get("SANDBOX_ACCESS", "restricted")
        if sandbox_access == "restricted":
            findings.append(Finding(
                check_id="DYN-SANDBOX-01",
                title="Sandbox Data Directory Restricted by Android Isolation",
                category="MASVS-STORAGE",
                tab_index=2,
                severity=Severity.INFO,
                status=CheckStatus.NEEDS_REVIEW,
                analysis_type=AnalysisType.DYNAMIC,
                automation_level=AutomationLevel.ASSISTED,
                confidence=Confidence.LOW,
                description=(
                    "Internal sandbox inspection could not read /data/data/<package> via run-as (likely a release/non-debuggable build). "
                    "Sandbox restriction is reported as a limitation rather than marking storage checks as passed."
                ),
                evidence=f"SANDBOX_ACCESS={sandbox_access}",
                remediation="Test local storage files on an authorized debuggable QA build or rooted test device.",
            ))
        else:
            findings.append(Finding(
                check_id="DYN-SANDBOX-01",
                title="Runtime Cache & WebView Directory Inventory",
                category="MASVS-STORAGE",
                tab_index=2,
                severity=Severity.INFO,
                status=CheckStatus.NEEDS_REVIEW,
                analysis_type=AnalysisType.DYNAMIC,
                automation_level=AutomationLevel.ASSISTED,
                confidence=Confidence.MEDIUM,
                description="Inspected accessible cache, code_cache, and app_webview directories via run-as.",
                evidence=f"SANDBOX_ACCESS=run-as\nCache/WebView file count: {values.get('CACHE_WEBVIEW_FILES', '0')}",
                remediation="Verify no sensitive tokens, responses, or credentials persist in cache or WebView storage after logout.",
            ))
        return findings
