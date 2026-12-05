"""Expanded AndroidManifest.xml and resource XML security checks (Sections 4.1 & 9)."""
import re
import zipfile
import xml.etree.ElementTree as ET
from typing import Dict, List

from core.models import AnalysisType, AutomationLevel, CheckStatus, Confidence, Finding, Severity


ANDROID_NS = "{http://schemas.android.com/apk/res/android}"


class ManifestAuditEngine:
    """Audit manifest task hijacking, FileProvider paths, custom permissions, cleartext, and backup rules."""

    def __init__(self, apk_path: str, manifest_xml: str):
        self.apk_path = apk_path
        self.manifest_xml = manifest_xml

    def audit(self) -> List[Finding]:
        findings: List[Finding] = []
        try:
            root = ET.fromstring(self.manifest_xml)
        except ET.ParseError:
            return findings

        pkg = root.attrib.get("package", "")
        custom_perms: Dict[str, str] = {}
        for perm in root.findall("permission"):
            p_name = perm.attrib.get(ANDROID_NS + "name")
            p_level = perm.attrib.get(ANDROID_NS + "protectionLevel", "normal")
            if p_name:
                custom_perms[p_name] = p_level

        app = root.find("application")
        if app is None:
            return findings

        # 1. android:usesCleartextTraffic
        if app.attrib.get(ANDROID_NS + "usesCleartextTraffic", "").lower() == "true":
            findings.append(Finding(
                check_id="AND-NETW-01",
                title="Manifest Enables Cleartext Traffic (usesCleartextTraffic=true)",
                category="MASVS-NETWORK",
                tab_index=5,
                severity=Severity.HIGH,
                status=CheckStatus.FAIL,
                analysis_type=AnalysisType.STATIC,
                affected_component=pkg or "application",
                source_file="AndroidManifest.xml",
                cwe_id="CWE-319",
                description="android:usesCleartextTraffic='true' allows unencrypted HTTP network connections across the app.",
                evidence="<application android:usesCleartextTraffic=\"true\">",
                remediation="Set android:usesCleartextTraffic='false' and enforce HTTPS in network_security_config.xml.",
                remediation_example='<application android:usesCleartextTraffic="false" android:networkSecurityConfig="@xml/network_security_config" ... />',
            ))

        # 2. Backup & dataExtractionRules check
        allow_backup = app.attrib.get(ANDROID_NS + "allowBackup", "true").lower() != "false"
        has_data_rules = bool(app.attrib.get(ANDROID_NS + "dataExtractionRules"))
        has_full_backup = bool(app.attrib.get(ANDROID_NS + "fullBackupContent"))
        if allow_backup and not (has_data_rules or has_full_backup):
            findings.append(Finding(
                check_id="AND-STOR-05",
                title="Application Backup Enabled Without Exclusion Rules",
                category="MASVS-STORAGE",
                tab_index=2,
                severity=Severity.MEDIUM,
                status=CheckStatus.FAIL,
                analysis_type=AnalysisType.STATIC,
                affected_component=pkg or "application",
                source_file="AndroidManifest.xml",
                cwe_id="CWE-530",
                description="android:allowBackup is not disabled and neither dataExtractionRules nor fullBackupContent is declared.",
                evidence=f"allowBackup={allow_backup}, dataExtractionRules={has_data_rules}, fullBackupContent={has_full_backup}",
                remediation="Set android:allowBackup='false' or configure strict exclusion rules in res/xml/data_extraction_rules.xml.",
            ))

        # 3. Task Hijacking (StrandHogg) check on Activities
        for activity in app.findall("activity"):
            name = activity.attrib.get(ANDROID_NS + "name", "UnknownActivity")
            launch_mode = activity.attrib.get(ANDROID_NS + "launchMode", "standard")
            task_affinity = activity.attrib.get(ANDROID_NS + "taskAffinity")
            if launch_mode in ("singleTask", "singleInstance") and task_affinity != "":
                findings.append(Finding(
                    check_id="STA-MANIFEST-TASK",
                    title=f"Potential Task Hijacking Exposure: {name.split('.')[-1]}",
                    category="MASVS-PLATFORM",
                    tab_index=6,
                    severity=Severity.MEDIUM,
                    status=CheckStatus.NEEDS_REVIEW,
                    analysis_type=AnalysisType.STATIC,
                    automation_level=AutomationLevel.ASSISTED,
                    confidence=Confidence.MEDIUM,
                    affected_component=f"{pkg}/{name}" if pkg else name,
                    source_file="AndroidManifest.xml",
                    class_name=name,
                    cwe_id="CWE-1021",
                    description=f"Activity '{name}' uses launchMode='{launch_mode}' without clearing android:taskAffinity=\"\".",
                    evidence=f"launchMode={launch_mode}, taskAffinity={task_affinity!r}",
                    remediation="Set android:taskAffinity=\"\" on sensitive activities or avoid singleTask/singleInstance where unneeded.",
                    remediation_example='<activity android:name=".MainActivity" android:launchMode="singleTask" android:taskAffinity="" />',
                ))

        # 4. Component permission protectionLevel checks
        for tag in ("activity", "service", "receiver", "provider"):
            for comp in app.findall(tag):
                c_name = comp.attrib.get(ANDROID_NS + "name", "Unknown")
                perm_used = comp.attrib.get(ANDROID_NS + "permission") or comp.attrib.get(ANDROID_NS + "readPermission")
                if perm_used and custom_perms.get(perm_used) == "normal":
                    findings.append(Finding(
                        check_id="STA-MANIFEST-PERM",
                        title=f"Exported Component Guarded by 'normal' Permission: {c_name.split('.')[-1]}",
                        category="MASVS-PLATFORM",
                        tab_index=6,
                        severity=Severity.MEDIUM,
                        status=CheckStatus.FAIL,
                        analysis_type=AnalysisType.STATIC,
                        affected_component=f"{pkg}/{c_name}" if pkg else c_name,
                        source_file="AndroidManifest.xml",
                        cwe_id="CWE-732",
                        description=f"Component '{c_name}' relies on custom permission '{perm_used}' with protectionLevel='normal', which any app can acquire.",
                        evidence=f"component={c_name}, permission={perm_used}, protectionLevel=normal",
                        remediation="Upgrade the custom permission protectionLevel to 'signature'.",
                    ))

        # 5. FileProvider paths inspection in res/xml/
        findings.extend(self._audit_file_providers(app, pkg))
        # 6. Layout XML keyboard input caching checks
        findings.extend(self._audit_layout_keyboard_caching())
        return findings

    def _audit_layout_keyboard_caching(self) -> List[Finding]:
        findings: List[Finding] = []
        sensitive_hint = re.compile(r"(password|pin|otp|cvv|card_number|ssn|secret)", re.IGNORECASE)
        safe_input_types = ("textPassword", "numberPassword", "textVisiblePassword", "textWebPassword", "textNoSuggestions")
        try:
            with zipfile.ZipFile(self.apk_path, "r") as zf:
                layout_files = [n for n in zf.namelist() if n.startswith("res/layout") and n.endswith(".xml")]
                for lf in layout_files:
                    raw = zf.read(lf).decode("latin-1", errors="ignore")
                    if "EditText" not in raw:
                        continue
                    for block in re.findall(r"<[^>]*EditText[\s\S]{0,600}?>", raw):
                        if sensitive_hint.search(block) and not any(st in block for st in safe_input_types):
                            findings.append(Finding(
                                check_id="STA-STOR-KEYBOARD",
                                title=f"Sensitive Input Field May Allow Keyboard Caching: {lf}",
                                category="MASVS-STORAGE",
                                tab_index=2,
                                severity=Severity.LOW,
                                status=CheckStatus.NEEDS_REVIEW,
                                automation_level=AutomationLevel.ASSISTED,
                                source_file=lf,
                                cwe_id="CWE-524",
                                description="EditText referencing sensitive keywords lacks textPassword/numberPassword/textNoSuggestions inputType attributes.",
                                evidence=f"Layout: {lf}",
                                remediation="Set android:inputType='textPassword|textNoSuggestions' or 'numberPassword' on sensitive fields.",
                            ))
                            break
        except (OSError, zipfile.BadZipFile):
            pass
        return findings

    def _audit_file_providers(self, app: ET.Element, pkg: str) -> List[Finding]:
        findings: List[Finding] = []
        provider_names = []
        for provider in app.findall("provider"):
            p_name = provider.attrib.get(ANDROID_NS + "name", "")
            if "FileProvider" in p_name or provider.findall("meta-data"):
                for md in provider.findall("meta-data"):
                    if md.attrib.get(ANDROID_NS + "name") == "android.support.FILE_PROVIDER_PATHS":
                        provider_names.append(p_name or "FileProvider")

        if not provider_names:
            return findings

        try:
            with zipfile.ZipFile(self.apk_path, "r") as zf:
                xml_files = [n for n in zf.namelist() if n.startswith("res/xml/") and n.endswith(".xml")]
                for xml_name in xml_files:
                    raw = zf.read(xml_name).decode("latin-1", errors="ignore")
                    if "<root-path" in raw or re.search(r'<external-path[^>]*path=["\']\.?/?["\']', raw):
                        findings.append(Finding(
                            check_id="STA-MANIFEST-FILEPROVIDER",
                            title=f"Overly Broad FileProvider Path Scope in {xml_name}",
                            category="MASVS-PLATFORM",
                            tab_index=6,
                            severity=Severity.HIGH,
                            status=CheckStatus.NEEDS_REVIEW,
                            analysis_type=AnalysisType.STATIC,
                            automation_level=AutomationLevel.ASSISTED,
                            affected_component=", ".join(provider_names),
                            source_file=xml_name,
                            cwe_id="CWE-22",
                            description="FileProvider configuration exposes root-path or whole external storage directory instead of narrow subdirectories.",
                            evidence=f"File: {xml_name} matched broad <root-path> or <external-path path='.'>",
                            remediation="Restrict FileProvider paths to specific internal subdirectories (e.g., <files-path name=\"shared\" path=\"shared/\"/>).",
                        ))
        except (OSError, zipfile.BadZipFile):
            pass
        return findings
