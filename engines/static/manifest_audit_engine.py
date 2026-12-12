"""Expanded AndroidManifest.xml and resource XML security checks (Sections 4.1 & 9)."""
import json
import re
import urllib.error
import urllib.request
import zipfile
import xml.etree.ElementTree as ET
from typing import Dict, List

from core.models import AnalysisType, AutomationLevel, CheckStatus, Confidence, Finding, Severity
from core.security import safe_parse_xml


ANDROID_NS = "{http://schemas.android.com/apk/res/android}"


class ManifestAuditEngine:
    """Audit manifest task hijacking, FileProvider paths, custom permissions, cleartext, and backup rules."""

    def __init__(self, apk_path: str, manifest_xml: str):
        self.apk_path = apk_path
        self.manifest_xml = manifest_xml

    def audit(self, target_sdk: int | None = None) -> List[Finding]:
        findings: List[Finding] = []
        try:
            root = safe_parse_xml(self.manifest_xml)
        except (ET.ParseError, ValueError):
            return findings

        pkg = root.attrib.get("package", "")
        if target_sdk is None:
            uses_sdk = root.find("uses-sdk")
            if uses_sdk is not None:
                raw_tsdk = uses_sdk.attrib.get(ANDROID_NS + "targetSdkVersion", "")
                if raw_tsdk.isdigit():
                    target_sdk = int(raw_tsdk)

        # 0. sharedUserId (deprecated / cross-app privilege risk)
        shared_uid = root.attrib.get(ANDROID_NS + "sharedUserId")
        if shared_uid:
            findings.append(Finding(
                check_id="STA-MANIFEST-UID",
                title="Deprecated android:sharedUserId Declared",
                category="MASVS-PLATFORM",
                tab_index=6,
                severity=Severity.MEDIUM,
                status=CheckStatus.NEEDS_REVIEW,
                automation_level=AutomationLevel.ASSISTED,
                affected_component=pkg or "manifest",
                source_file="AndroidManifest.xml",
                cwe_id="CWE-250",
                description="android:sharedUserId allows multiple apps signed with the same key to share UID and data; deprecated in Android 13+.",
                evidence=f"android:sharedUserId={shared_uid!r}",
                remediation="Remove sharedUserId and migrate to explicit IPC with signature-protected services or providers.",
            ))

        # 0b. MASVS-PLATFORM-3 overlay / accessibility / tapjacking indicators in manifest permissions
        declared_perms = {p.attrib.get(ANDROID_NS + "name", "") for p in root.findall("uses-permission")}
        if "android.permission.SYSTEM_ALERT_WINDOW" in declared_perms:
            findings.append(Finding(
                check_id="STA-PLATFORM-UI",
                title="Overlay Permission Declared (SYSTEM_ALERT_WINDOW)",
                category="MASVS-PLATFORM",
                tab_index=6,
                severity=Severity.MEDIUM,
                status=CheckStatus.NEEDS_REVIEW,
                automation_level=AutomationLevel.ASSISTED,
                masvs_ref="MASVS-PLATFORM-3",
                source_file="AndroidManifest.xml",
                description="SYSTEM_ALERT_WINDOW permits drawing overlays over other apps; review necessity and tapjacking defenses.",
                evidence="uses-permission android.permission.SYSTEM_ALERT_WINDOW",
                remediation="Remove SYSTEM_ALERT_WINDOW unless strictly required and set filterTouchesWhenObscured='true' on sensitive UI controls.",
            ))
        custom_perms: Dict[str, str] = {}
        for perm in root.findall("permission"):
            p_name = perm.attrib.get(ANDROID_NS + "name")
            p_level = perm.attrib.get(ANDROID_NS + "protectionLevel", "normal")
            if p_name:
                custom_perms[p_name] = p_level

        app = root.find("application")
        if app is None:
            return findings

        # 0c. android:testOnly
        if app.attrib.get(ANDROID_NS + "testOnly", "").lower() == "true":
            findings.append(Finding(
                check_id="STA-MANIFEST-TESTONLY",
                title="Application Marked android:testOnly='true'",
                category="MASVS-CODE",
                tab_index=7,
                severity=Severity.HIGH,
                status=CheckStatus.FAIL,
                affected_component=pkg or "application",
                source_file="AndroidManifest.xml",
                description="android:testOnly='true' indicates a non-production test build.",
                evidence="<application android:testOnly=\"true\">",
                remediation="Remove android:testOnly='true' in release builds.",
            ))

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

        # 1b. android:requestLegacyExternalStorage
        if app.attrib.get(ANDROID_NS + "requestLegacyExternalStorage", "").lower() == "true":
            findings.append(Finding(
                check_id="STA-MANIFEST-LEGACY-STORAGE",
                title="Manifest Enables Legacy External Storage (requestLegacyExternalStorage=true)",
                category="MASVS-STORAGE",
                tab_index=2,
                severity=Severity.MEDIUM,
                status=CheckStatus.FAIL,
                analysis_type=AnalysisType.STATIC,
                affected_component=pkg or "application",
                source_file="AndroidManifest.xml",
                cwe_id="CWE-732",
                description="android:requestLegacyExternalStorage='true' opts out of Android 10 scoped storage isolation.",
                evidence='<application android:requestLegacyExternalStorage="true">',
                remediation="Remove requestLegacyExternalStorage='true' and use scoped storage / MediaStore APIs.",
            ))

        # 1c. android:networkSecurityConfig attribute explicitly checked on <application>
        nsc_attr = app.attrib.get(ANDROID_NS + "networkSecurityConfig")
        if not nsc_attr:
            findings.append(Finding(
                check_id="AND-NETW-04",
                title="Missing android:networkSecurityConfig Attribute in Manifest",
                category="MASVS-NETWORK",
                tab_index=5,
                severity=Severity.MEDIUM,
                status=CheckStatus.NEEDS_REVIEW,
                analysis_type=AnalysisType.STATIC,
                automation_level=AutomationLevel.ASSISTED,
                affected_component=pkg or "application",
                source_file="AndroidManifest.xml",
                description="<application> does not declare android:networkSecurityConfig; verify explicit TLS/cleartext and pinning policies.",
                evidence="android:networkSecurityConfig attribute absent on <application>",
                remediation="Create res/xml/network_security_config.xml disabling cleartext and user CAs, and reference it via android:networkSecurityConfig.",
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
        # 6. Layout XML keyboard caching & MASVS-PLATFORM-3 tapjacking checks
        findings.extend(self._audit_layout_keyboard_caching())
        # 7. Android 13/14/15 dynamic receiver & foreground service checks
        findings.extend(self._audit_modern_platform_behaviors(app, target_sdk))
        return findings

    def _audit_modern_platform_behaviors(self, app: ET.Element, target_sdk: int | None) -> List[Finding]:
        findings: List[Finding] = []
        # Android 14+ foregroundServiceType check
        for svc in app.findall("service"):
            svc_name = svc.attrib.get(ANDROID_NS + "name", "UnknownService")
            fg_type = svc.attrib.get(ANDROID_NS + "foregroundServiceType")
            if target_sdk and target_sdk >= 34 and svc.attrib.get(ANDROID_NS + "exported", "").lower() == "true" and not fg_type:
                findings.append(Finding(
                    check_id="STA-ANDROID14-FGS",
                    title=f"Exported Service Missing foregroundServiceType (Android 14+): {svc_name.split('.')[-1]}",
                    category="MASVS-PLATFORM",
                    tab_index=6,
                    severity=Severity.LOW,
                    status=CheckStatus.NEEDS_REVIEW,
                    automation_level=AutomationLevel.ASSISTED,
                    affected_component=svc_name,
                    source_file="AndroidManifest.xml",
                    description="Android 14 (API 34+) requires explicit foregroundServiceType declarations for foreground services.",
                    evidence=f"targetSdk={target_sdk}, service={svc_name}, foregroundServiceType=missing",
                    remediation="Declare narrow android:foregroundServiceType values if this service runs in the foreground.",
                ))

        # Check DEX for registerReceiver without RECEIVER_NOT_EXPORTED / RECEIVER_EXPORTED + MASVS-PLATFORM-3 filterTouchesWhenObscured
        try:
            with zipfile.ZipFile(self.apk_path, "r") as zf:
                names = zf.namelist()
                dex_names = [n for n in names if re.fullmatch(r"classes(?:\d+)?\.dex", n)]
                if not dex_names:
                    return findings
                dex_combined = "".join(zf.read(n).decode("latin-1", errors="ignore") for n in dex_names)
                layout_combined = "".join(
                    zf.read(n).decode("latin-1", errors="ignore")
                    for n in names
                    if n.startswith("res/layout") and n.endswith(".xml")
                )
                if "registerReceiver" in dex_combined and "RECEIVER_NOT_EXPORTED" not in dex_combined and "RECEIVER_EXPORTED" not in dex_combined:
                    findings.append(Finding(
                        check_id="STA-ANDROID14-RECEIVER",
                        title="Dynamic BroadcastReceiver Registration Lacks Export Flag (RECEIVER_NOT_EXPORTED)",
                        category="MASVS-PLATFORM",
                        tab_index=6,
                        severity=Severity.MEDIUM,
                        status=CheckStatus.NEEDS_REVIEW,
                        automation_level=AutomationLevel.ASSISTED,
                        masvs_ref="MASVS-PLATFORM-1",
                        cwe_id="CWE-927",
                        description="registerReceiver() detected without RECEIVER_NOT_EXPORTED / RECEIVER_EXPORTED (enforced on Android 13/14+).",
                        evidence="registerReceiver found in DEX without RECEIVER_NOT_EXPORTED constant.",
                        remediation="Pass Context.RECEIVER_NOT_EXPORTED to ContextCompat.registerReceiver() for internal receivers.",
                    ))
                has_tapjacking_guard = any(
                    marker in dex_combined or marker in layout_combined
                    for marker in ("filterTouchesWhenObscured", "setFilterTouchesWhenObscured", "FLAG_WINDOW_IS_OBSCURED")
                )
                if not has_tapjacking_guard:
                    findings.append(Finding(
                        check_id="STA-PLATFORM-TAPJACKING",
                        title="Tapjacking Protection (filterTouchesWhenObscured) Not Observed",
                        category="MASVS-PLATFORM",
                        tab_index=6,
                        severity=Severity.LOW,
                        status=CheckStatus.NEEDS_REVIEW,
                        automation_level=AutomationLevel.ASSISTED,
                        masvs_ref="MASVS-PLATFORM-3",
                        cwe_id="CWE-1021",
                        description="No filterTouchesWhenObscured / setFilterTouchesWhenObscured usage observed in DEX or layouts for sensitive screens.",
                        evidence="Missing filterTouchesWhenObscured indicator in DEX and layout resources.",
                        remediation="Enable android:filterTouchesWhenObscured='true' or check FLAG_WINDOW_IS_OBSCURED on sensitive confirmation views.",
                    ))

                # Static FLAG_SECURE absence check when sensitive activities exist in manifest
                sensitive_act_re = re.compile(r"(login|signin|auth|pin|mpin|otp|password|payment|checkout|wallet|card)", re.IGNORECASE)
                sensitive_acts = [
                    act.attrib.get(ANDROID_NS + "name", "")
                    for act in app.findall("activity")
                    if sensitive_act_re.search(act.attrib.get(ANDROID_NS + "name", ""))
                ]
                has_flag_secure = ("FLAG_SECURE" in dex_combined or "setFlags(8192" in dex_combined or "0x2000" in dex_combined)
                if sensitive_acts and not has_flag_secure:
                    findings.append(Finding(
                        check_id="AND-STOR-08",
                        title="Missing FLAG_SECURE Protection on Sensitive Screens (Static)",
                        category="MASVS-STORAGE",
                        tab_index=2,
                        severity=Severity.MEDIUM,
                        status=CheckStatus.NEEDS_REVIEW,
                        automation_level=AutomationLevel.ASSISTED,
                        affected_component=", ".join(sensitive_acts[:5]),
                        source_file="AndroidManifest.xml",
                        cwe_id="CWE-200",
                        description="Sensitive activities (login/PIN/payment) are declared in the manifest, while no FLAG_SECURE (0x2000) window protection was observed in DEX.",
                        evidence=f"Sensitive activities: {', '.join(sensitive_acts[:8])}\nFLAG_SECURE observed in DEX: False",
                        remediation="Apply window.setFlags(WindowManager.LayoutParams.FLAG_SECURE, WindowManager.LayoutParams.FLAG_SECURE) on sensitive screens.",
                    ))
        except (OSError, zipfile.BadZipFile):
            pass
        return findings

    @staticmethod
    def verify_app_links(deep_links: List[Dict[str, object]], timeout: int = 5) -> List[Finding]:
        """Optional read-only fetch of /.well-known/assetlinks.json for HTTPS App Link hosts."""
        findings: List[Finding] = []
        hosts = sorted({
            str(h)
            for link in deep_links
            if str(link.get("scheme", "")).lower() == "https"
            for h in (link.get("hosts") or [])
            if isinstance(h, str) and "." in h
        })
        for host in hosts[:10]:
            url = f"https://{host}/.well-known/assetlinks.json"
            try:
                req = urllib.request.Request(url, method="GET")
                with urllib.request.urlopen(req, timeout=timeout) as resp:
                    body = resp.read(65536).decode("utf-8", errors="replace")
                    parsed = json.loads(body)
                    ok = isinstance(parsed, list) and any(
                        isinstance(row, dict) and "delegate_permission/common.handle_all_urls" in (row.get("relation") or [])
                        for row in parsed
                    )
                    findings.append(Finding(
                        check_id="TIR-DEEPLINK",
                        title=f"Digital Asset Links Verification ({host})",
                        category="MASVS-PLATFORM",
                        tab_index=6,
                        severity=Severity.INFO if ok else Severity.MEDIUM,
                        status=CheckStatus.PASS if ok else CheckStatus.FAIL,
                        analysis_type=AnalysisType.DYNAMIC,
                        affected_component=url,
                        description="Fetched /.well-known/assetlinks.json to confirm App Link domain verification.",
                        evidence=f"HTTP {resp.status}; handle_all_urls_present={ok}",
                        remediation=None if ok else "Publish valid /.well-known/assetlinks.json with your app package and signing SHA-256.",
                    ))
            except Exception as exc:
                findings.append(Finding(
                    check_id="TIR-DEEPLINK",
                    title=f"Digital Asset Links Unreachable ({host})",
                    category="MASVS-PLATFORM",
                    tab_index=6,
                    severity=Severity.LOW,
                    status=CheckStatus.NEEDS_REVIEW,
                    analysis_type=AnalysisType.DYNAMIC,
                    affected_component=url,
                    description="Could not fetch /.well-known/assetlinks.json for App Link verification.",
                    evidence=str(exc)[:250],
                ))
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
