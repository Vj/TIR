"""Cross-platform framework detection and static inspection (React Native, Flutter, Xamarin, Cordova, Unity)."""
import re
import zipfile
from typing import Any, Dict, List, Tuple
from urllib.parse import urlsplit

from core.models import AnalysisType, AutomationLevel, CheckStatus, Confidence, Finding, Severity
from core.security import redact_sensitive_text, safe_read_zip_member


HERMES_MAGIC = b"\xc6\x1f\xbc\x03\xc1\x03\x19\x1f"
_URL_RE = re.compile(r"https?://[A-Za-z0-9.-]+(?::[0-9]{1,5})?(?:/[A-Za-z0-9._~:/?#\[\]@!$&'()*+,;=%-]*)?")
_SECRET_RE = re.compile(r"(?i)(?:api[_-]?key|client[_-]?secret|auth[_-]?token|bearer\s+)[A-Za-z0-9._\-+/=]{12,}")


class FrameworkEngine:
    """Detect cross-platform runtimes in Workspace 01 and inspect framework-specific bundles."""

    def __init__(self, apk_path: str):
        self.apk_path = apk_path

    @staticmethod
    def _extract_printable_strings(data: bytes, min_len: int = 8) -> List[str]:
        return [
            m.decode("latin-1", errors="ignore")
            for m in re.findall(rb"[ -~]{" + str(min_len).encode() + rb",}", data)
        ]

    def audit(self) -> Tuple[List[Finding], Dict[str, Any]]:
        findings: List[Finding] = []
        detected_frameworks: List[str] = []
        extracted_endpoints: List[Dict[str, str]] = []
        framework_details: Dict[str, Any] = {}

        try:
            with zipfile.ZipFile(self.apk_path, "r") as zf:
                names = zf.namelist()

                # 1. React Native / Hermes
                rn_bundles = [n for n in names if n == "assets/index.android.bundle" or n.endswith(".bundle") or n.endswith(".hbc")]
                has_rn_so = any("libreactnativejni.so" in n or "libhermes.so" in n for n in names)
                if rn_bundles or has_rn_so:
                    detected_frameworks.append("React Native")
                    is_hermes = False
                    rn_secrets: List[str] = []
                    async_storage_refs = 0
                    for bname in rn_bundles[:4]:
                        raw = safe_read_zip_member(zf, bname)
                        if raw.startswith(HERMES_MAGIC):
                            is_hermes = True
                            text = "\n".join(self._extract_printable_strings(raw, min_len=6))
                        else:
                            text = raw.decode("utf-8", errors="ignore")
                        if "AsyncStorage" in text:
                            async_storage_refs += 1
                        for u in _URL_RE.findall(text)[:80]:
                            parsed = urlsplit(u)
                            if parsed.hostname:
                                extracted_endpoints.append({
                                    "scheme": parsed.scheme.lower(),
                                    "host": parsed.hostname.lower(),
                                    "path": parsed.path or "/",
                                    "source": bname,
                                })
                        for sec in _SECRET_RE.findall(text)[:10]:
                            rn_secrets.append(f"{bname}: {redact_sensitive_text(sec[:60])}")

                    framework_details["react_native"] = {"hermes_bytecode": is_hermes, "bundles": rn_bundles}
                    if async_storage_refs:
                        findings.append(Finding(
                            check_id="TIR-RN-STORAGE",
                            title="React Native AsyncStorage Usage Detected",
                            category="MASVS-STORAGE",
                            tab_index=2,
                            severity=Severity.MEDIUM,
                            status=CheckStatus.NEEDS_REVIEW,
                            automation_level=AutomationLevel.ASSISTED,
                            source_file=rn_bundles[0] if rn_bundles else "assets/index.android.bundle",
                            description="AsyncStorage is unencrypted by default on Android; verify no tokens or PII are stored in AsyncStorage.",
                            evidence=f"Found AsyncStorage references in {async_storage_refs} bundle(s); Hermes={is_hermes}.",
                            remediation="Use Keychain/Keystore-backed encrypted storage (e.g., react-native-keychain or MMKV with encryption).",
                        ))
                    if rn_secrets:
                        findings.append(Finding(
                            check_id="TIR-RN-SECRETS",
                            title="Potential Hardcoded Secrets in React Native Bundle",
                            category="Information Gathering and Static Setup",
                            tab_index=1,
                            severity=Severity.HIGH,
                            status=CheckStatus.NEEDS_REVIEW,
                            automation_level=AutomationLevel.ASSISTED,
                            source_file=rn_bundles[0] if rn_bundles else "assets/index.android.bundle",
                            description="Secret-like assignments detected inside JavaScript/Hermes bundle strings.",
                            evidence="\n".join(rn_secrets[:10]),
                            remediation="Move secrets to authenticated backend endpoints.",
                        ))

                # 2. Flutter
                flutter_libs = [n for n in names if n.endswith("libflutter.so") or n.endswith("libapp.so")]
                if flutter_libs:
                    detected_frameworks.append("Flutter")
                    app_sos = [n for n in names if n.endswith("libapp.so")]
                    flutter_urls: List[str] = []
                    for so_name in app_sos[:2]:
                        raw = safe_read_zip_member(zf, so_name)
                        text = "\n".join(self._extract_printable_strings(raw, min_len=8))
                        for u in _URL_RE.findall(text)[:100]:
                            parsed = urlsplit(u)
                            if parsed.hostname and "." in parsed.hostname:
                                flutter_urls.append(u)
                                extracted_endpoints.append({
                                    "scheme": parsed.scheme.lower(),
                                    "host": parsed.hostname.lower(),
                                    "path": parsed.path or "/",
                                    "source": so_name,
                                })
                    framework_details["flutter"] = {"libraries": flutter_libs, "recovered_url_count": len(set(flutter_urls))}
                    findings.append(Finding(
                        check_id="TIR-FLUTTER-NET",
                        title="Flutter Runtime Detected (System Proxy & NSC Ignored by Default)",
                        category="MASVS-NETWORK",
                        tab_index=5,
                        severity=Severity.INFO,
                        status=CheckStatus.NEEDS_REVIEW,
                        automation_level=AutomationLevel.ASSISTED,
                        source_file=flutter_libs[0],
                        description=(
                            "Flutter's Dart HttpClient ignores Android system proxy settings and Android Network Security Config by default. "
                            "Standard --mitm-flows captures will miss Flutter traffic unless routed via transparent gateway/VPN/iptables on an authorized test network."
                        ),
                        evidence=f"Detected libraries: {', '.join(flutter_libs)}\nRecovered snapshot URLs: {len(set(flutter_urls))}",
                        remediation="Verify TLS pinning and proxy behavior using authorized transparent routing on a dedicated test environment.",
                    ))

                # 3. Xamarin / .NET MAUI
                dlls = [n for n in names if n.startswith("assemblies/") and n.lower().endswith(".dll")]
                if dlls or any("libmonodroid.so" in n for n in names):
                    detected_frameworks.append("Xamarin / .NET")
                    ssl_bypass_hits: List[str] = []
                    for dll in dlls[:40]:
                        raw = safe_read_zip_member(zf, dll)
                        text = "\n".join(self._extract_printable_strings(raw, min_len=8))
                        if "ServerCertificateValidationCallback" in text:
                            ssl_bypass_hits.append(dll)
                        for u in _URL_RE.findall(text)[:40]:
                            parsed = urlsplit(u)
                            if parsed.hostname:
                                extracted_endpoints.append({
                                    "scheme": parsed.scheme.lower(),
                                    "host": parsed.hostname.lower(),
                                    "path": parsed.path or "/",
                                    "source": dll,
                                })
                    framework_details["xamarin"] = {"assembly_count": len(dlls), "sample_assemblies": dlls[:15]}
                    if ssl_bypass_hits:
                        findings.append(Finding(
                            check_id="TIR-XAMARIN-TLS",
                            title="Xamarin ServerCertificateValidationCallback Reference Detected",
                            category="MASVS-NETWORK",
                            tab_index=5,
                            severity=Severity.HIGH,
                            status=CheckStatus.NEEDS_REVIEW,
                            automation_level=AutomationLevel.ASSISTED,
                            source_file=ssl_bypass_hits[0],
                            description="Custom .NET TLS certificate validation callback detected; inspect whether it unconditionally returns true.",
                            evidence="\n".join(ssl_bypass_hits[:10]),
                            remediation="Do not return true unconditionally in ServerCertificateValidationCallback.",
                        ))

                # 4. Cordova / Ionic / Capacitor
                www_files = [n for n in names if n.startswith("assets/www/")]
                if www_files:
                    detected_frameworks.append("Cordova / Ionic / Capacitor")
                    dom_sinks: List[str] = []
                    for wf in [f for f in www_files if f.endswith((".js", ".html"))][:40]:
                        txt = safe_read_zip_member(zf, wf).decode("utf-8", errors="ignore")
                        if "eval(" in txt or "innerHTML" in txt:
                            dom_sinks.append(wf)
                        for u in _URL_RE.findall(txt)[:40]:
                            parsed = urlsplit(u)
                            if parsed.hostname:
                                extracted_endpoints.append({
                                    "scheme": parsed.scheme.lower(),
                                    "host": parsed.hostname.lower(),
                                    "path": parsed.path or "/",
                                    "source": wf,
                                })
                    framework_details["cordova"] = {"www_files": len(www_files)}
                    if dom_sinks:
                        findings.append(Finding(
                            check_id="TIR-CORDOVA-DOM",
                            title="Potential Unsafe DOM / eval() Sinks in assets/www",
                            category="MASVS-PLATFORM",
                            tab_index=6,
                            severity=Severity.MEDIUM,
                            status=CheckStatus.NEEDS_REVIEW,
                            automation_level=AutomationLevel.ASSISTED,
                            source_file=dom_sinks[0],
                            description="Hybrid web assets reference eval() or innerHTML; verify untrusted inputs cannot reach DOM sinks.",
                            evidence="\n".join(dom_sinks[:10]),
                            remediation="Enforce strict CSP and use textContent / safe templating instead of eval() or innerHTML.",
                        ))

                # 5. Unity
                if any("libunity.so" in n for n in names) or any(n.startswith("assets/bin/Data/") for n in names):
                    detected_frameworks.append("Unity")
                    framework_details["unity"] = {"detected": True}

        except (OSError, zipfile.BadZipFile, ValueError):
            pass

        # Flag exposed admin portals or webhook URLs recovered from cross-platform bundles/binaries
        sensitive_url_hits = sorted({
            f"{ep['scheme']}://{ep['host']}{ep['path']} ({ep['source']})"
            for ep in extracted_endpoints
            if (
                ep["host"].startswith("admin.")
                or "/admin" in ep.get("path", "").lower()
                or "/webhook" in ep.get("path", "").lower()
                or any(wh in ep["host"] for wh in ("hooks.slack.com", "discord.com", "hooks.zapier.com"))
            )
        })
        if sensitive_url_hits:
            findings.append(Finding(
                check_id="AND-RECON-04",
                title=f"Exposed Admin Portal or Webhook Endpoints in Framework Bundle ({len(sensitive_url_hits)})",
                category="Information Gathering and Static Setup",
                tab_index=1,
                severity=Severity.HIGH,
                status=CheckStatus.NEEDS_REVIEW,
                automation_level=AutomationLevel.ASSISTED,
                cwe_id="CWE-200",
                description="Cross-platform runtime assets or native snapshots contain admin portal or webhook URLs (potential embedded capability URL).",
                evidence="\n".join(redact_sensitive_text(hit) for hit in sensitive_url_hits[:15]),
                remediation="Remove admin URLs and secret webhook URLs from client binaries and proxy actions through authenticated backend APIs.",
            ))

        primary_framework = ", ".join(detected_frameworks) if detected_frameworks else "Native Android (Java/Kotlin)"
        findings.insert(0, Finding(
            check_id="TIR-FRAMEWORK-01",
            title=f"Application Runtime Framework Identified: {primary_framework}",
            category="Information Gathering and Static Setup",
            tab_index=1,
            severity=Severity.INFO,
            status=CheckStatus.PASS,
            analysis_type=AnalysisType.STATIC,
            confidence=Confidence.HIGH,
            description="Detected target runtime architecture to guide rule selection and dynamic proxy/instrumentation expectations.",
            evidence=f"Detected Frameworks: {primary_framework}\nRecovered Framework Endpoints: {len(extracted_endpoints)}",
        ))
        return findings, {
            "primary_framework": primary_framework,
            "frameworks": detected_frameworks or ["Native Android"],
            "details": framework_details,
            "endpoints": extracted_endpoints,
        }
