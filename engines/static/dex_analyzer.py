"""Context-aware DEX bytecode security analyzer (Sections 4.2, 6, 7, 14, 15)."""
import re
import zipfile
from typing import Dict, List, Optional, Tuple

from core.models import AnalysisType, AutomationLevel, CheckStatus, Confidence, Finding, Severity
from core.security import redact_sensitive_text


_IGNORED_PREFIXES = (
    "com/google/android/gms/",
    "com/google/android/material/",
    "androidx/",
    "android/support/",
    "kotlin/",
    "kotlinx/",
)


class DexAnalyzer:
    """In-process DEX analyzer capturing enclosing class/method context and remediation guidance."""

    def __init__(self, apk_path: str):
        self.apk_path = apk_path

    @staticmethod
    def _extract_context(data: str, pos: int) -> Tuple[Optional[str], Optional[str]]:
        """Best-effort extraction of enclosing class descriptor and nearby method symbol."""
        window = data[max(0, pos - 3000):pos]
        classes = re.findall(r"L([A-Za-z0-9_$]+(?:/[A-Za-z0-9_$]+)+);", window)
        raw_class = classes[-1] if classes else None
        if raw_class and any(raw_class.startswith(p) for p in _IGNORED_PREFIXES):
            return raw_class.replace("/", "."), None
        methods = re.findall(r"->([A-Za-z0-9_<>]+)\(", window)
        method_name = methods[-1] if methods else None
        return (raw_class.replace("/", ".") if raw_class else None), method_name

    @staticmethod
    def _is_ignored_class(class_name: Optional[str]) -> bool:
        if not class_name:
            return False
        slash = class_name.replace(".", "/")
        return any(slash.startswith(p) for p in _IGNORED_PREFIXES)

    def audit(self) -> List[Finding]:
        findings: List[Finding] = []
        seen: set[tuple] = set()

        try:
            with zipfile.ZipFile(self.apk_path, "r") as zf:
                dex_files = sorted(n for n in zf.namelist() if re.fullmatch(r"classes(?:\d+)?\.dex", n))
                for dex_name in dex_files:
                    data = zf.read(dex_name).decode("latin-1", errors="ignore")
                    findings.extend(self._audit_crypto_extensions(dex_name, data, seen))
                    findings.extend(self._audit_deserialization_and_fileops(dex_name, data, seen))
                    findings.extend(self._audit_auth_and_storage_indicators(dex_name, data, seen))
                    findings.extend(self._audit_privacy_and_logging(dex_name, data, seen))
        except (OSError, zipfile.BadZipFile):
            return findings

        return findings

    def _add_unique(self, findings: List[Finding], seen: set[tuple], key: tuple, finding: Finding) -> None:
        if key not in seen:
            seen.add(key)
            findings.append(finding)

    def _audit_crypto_extensions(self, dex_name: str, data: str, seen: set[tuple]) -> List[Finding]:
        findings: List[Finding] = []

        # 1. Weak MessageDigest hashes (MD5 / SHA-1) when MessageDigest API is present
        if "MessageDigest" in data:
            for m in re.finditer(r'"(MD5|SHA-1|SHA1)"', data, re.IGNORECASE):
                algo = m.group(1).upper()
                cls_name, m_name = self._extract_context(data, m.start())
                if self._is_ignored_class(cls_name):
                    continue
                self._add_unique(
                    findings, seen, ("hash", algo, cls_name),
                    Finding(
                        check_id="STA-DEX-CRYPTO",
                        title=f"Weak Hash Algorithm Reference ({algo})",
                        category="MASVS-CRYPTO",
                        tab_index=3,
                        severity=Severity.MEDIUM,
                        status=CheckStatus.NEEDS_REVIEW,
                        automation_level=AutomationLevel.ASSISTED,
                        confidence=Confidence.MEDIUM,
                        source_file=dex_name,
                        class_name=cls_name,
                        method_name=m_name,
                        cwe_id="CWE-328",
                        description=f"Weak digest algorithm '{algo}' found alongside MessageDigest APIs; verify it is not used for passwords, tokens, or integrity checks.",
                        evidence=f"File: {dex_name} | Class: {cls_name or 'Unknown'} | Method: {m_name or 'Unknown'} | Literal: {algo}",
                        remediation="Use SHA-256 or SHA-512 for integrity digests and Argon2id/PBKDF2-HMAC-SHA256 for passwords.",
                        remediation_example='MessageDigest digest = MessageDigest.getInstance("SHA-256");',
                    ),
                )

        # 2. Weak RSA PKCS1Padding or PBKDF2WithHmacSHA1
        for pattern, label, sev, rec in (
            (r'"RSA/(?:ECB|NONE)/PKCS1Padding"', "RSA PKCS#1 v1.5 Padding", Severity.MEDIUM, "Prefer RSA/ECB/OAEPWithSHA-256AndMGF1Padding."),
            (r'"PBKDF2WithHmacSHA1"', "PBKDF2 with SHA-1", Severity.MEDIUM, "Upgrade KDF to PBKDF2WithHmacSHA256 with >= 210,000 iterations."),
        ):
            for m in re.finditer(pattern, data):
                cls_name, m_name = self._extract_context(data, m.start())
                if self._is_ignored_class(cls_name):
                    continue
                self._add_unique(
                    findings, seen, ("kdf_rsa", label, cls_name),
                    Finding(
                        check_id="STA-DEX-CRYPTO",
                        title=f"Legacy Cryptographic Configuration: {label}",
                        category="MASVS-CRYPTO",
                        tab_index=3,
                        severity=sev,
                        status=CheckStatus.NEEDS_REVIEW,
                        automation_level=AutomationLevel.ASSISTED,
                        source_file=dex_name,
                        class_name=cls_name,
                        method_name=m_name,
                        cwe_id="CWE-327",
                        description=f"Detected {label} in DEX string pool.",
                        evidence=f"File: {dex_name} | Class: {cls_name or 'Unknown'} | Config: {m.group(0)}",
                        remediation=rec,
                    ),
                )

        # 3. Static IV indicator (IvParameterSpec paired with getBytes() literal)
        for m in re.finditer(r'IvParameterSpec', data):
            window = data[max(0, m.start() - 400):min(len(data), m.end() + 200)]
            if "getBytes" in window and "SecureRandom" not in window:
                cls_name, m_name = self._extract_context(data, m.start())
                if self._is_ignored_class(cls_name):
                    continue
                self._add_unique(
                    findings, seen, ("static_iv", cls_name),
                    Finding(
                        check_id="STA-DEX-CRYPTO",
                        title="Potential Static Initialization Vector (IvParameterSpec)",
                        category="MASVS-CRYPTO",
                        tab_index=3,
                        severity=Severity.HIGH,
                        status=CheckStatus.NEEDS_REVIEW,
                        automation_level=AutomationLevel.ASSISTED,
                        source_file=dex_name,
                        class_name=cls_name,
                        method_name=m_name,
                        cwe_id="CWE-329",
                        description="IvParameterSpec appears near String.getBytes without SecureRandom in the immediate bytecode window.",
                        evidence=f"File: {dex_name} | Class: {cls_name or 'Unknown'} | Method: {m_name or 'Unknown'}",
                        remediation="Generate a fresh cryptographic random IV per encryption operation using SecureRandom.",
                    ),
                )

        # 4. Hardcoded symmetric key bytes hint (SecretKeySpec near getBytes without KeyGenerator/AndroidKeyStore)
        for m in re.finditer(r'SecretKeySpec', data):
            window = data[max(0, m.start() - 400):min(len(data), m.end() + 200)]
            if "getBytes" in window and "KeyGenerator" not in window and "AndroidKeyStore" not in window:
                cls_name, m_name = self._extract_context(data, m.start())
                if self._is_ignored_class(cls_name):
                    continue
                self._add_unique(
                    findings, seen, ("hardcoded_key", cls_name),
                    Finding(
                        check_id="STA-DEX-CRYPTO",
                        title="Potential Hardcoded Symmetric Key Material (SecretKeySpec)",
                        category="MASVS-CRYPTO",
                        tab_index=3,
                        severity=Severity.HIGH,
                        status=CheckStatus.NEEDS_REVIEW,
                        automation_level=AutomationLevel.ASSISTED,
                        source_file=dex_name,
                        class_name=cls_name,
                        method_name=m_name,
                        cwe_id="CWE-321",
                        description="SecretKeySpec is referenced near String.getBytes() without KeyGenerator or AndroidKeyStore.",
                        evidence=f"File: {dex_name} | Class: {cls_name or 'Unknown'} | Method: {m_name or 'Unknown'}",
                        remediation="Generate and store symmetric keys inside AndroidKeyStore rather than deriving them from hardcoded strings.",
                    ),
                )

        # 5. AndroidKeyStore KeyGenParameterSpec key rotation / user-auth binding hints
        if "KeyGenParameterSpec$Builder" in data:
            pos = data.find("KeyGenParameterSpec$Builder")
            cls_name, m_name = self._extract_context(data, pos)
            if not self._is_ignored_class(cls_name):
                missing_opts = []
                if "setUserAuthenticationRequired" not in data:
                    missing_opts.append("setUserAuthenticationRequired")
                if "setKeyValidityForOriginationEnd" not in data and "setKeyValidityEnd" not in data:
                    missing_opts.append("key rotation / validity window")
                if missing_opts:
                    self._add_unique(
                        findings, seen, ("keystore_spec", cls_name),
                        Finding(
                            check_id="AND-CRYP-02",
                            title="AndroidKeyStore KeyGenParameterSpec Hardening Review",
                            category="MASVS-CRYPTO",
                            tab_index=3,
                            severity=Severity.LOW,
                            status=CheckStatus.NEEDS_REVIEW,
                            automation_level=AutomationLevel.ASSISTED,
                            source_file=dex_name,
                            class_name=cls_name,
                            method_name=m_name,
                            description="KeyGenParameterSpec.Builder detected without explicit user-authentication binding or key validity/rotation limits.",
                            evidence=f"File: {dex_name} | Missing options: {', '.join(missing_opts)}",
                            remediation="Configure setUserAuthenticationRequired(true) for sensitive keys and enforce key validity/rotation policies.",
                        ),
                    )
        return findings

    def _audit_deserialization_and_fileops(self, dex_name: str, data: str, seen: set[tuple]) -> List[Finding]:
        findings: List[Finding] = []
        if "ObjectInputStream;->readObject" in data or "Ljava/io/ObjectInputStream;" in data:
            pos = data.find("ObjectInputStream")
            cls_name, m_name = self._extract_context(data, pos)
            self._add_unique(
                findings, seen, ("deser", dex_name, cls_name),
                Finding(
                    check_id="STA-DEX-DESERIALIZATION",
                    title="Unsafe Java Object Deserialization API (ObjectInputStream)",
                    category="MASVS-CODE",
                    tab_index=7,
                    severity=Severity.HIGH,
                    status=CheckStatus.NEEDS_REVIEW,
                    automation_level=AutomationLevel.ASSISTED,
                    source_file=dex_name,
                    class_name=cls_name,
                    method_name=m_name,
                    cwe_id="CWE-502",
                    description="ObjectInputStream deserialization can lead to arbitrary gadget execution if untrusted bytes reach readObject().",
                    evidence=f"File: {dex_name} | Class: {cls_name or 'Unknown'} | API: ObjectInputStream",
                    remediation="Replace Java serialization with safe JSON/Protobuf schemas or enforce ObjectInputFilter allow-lists.",
                ),
            )

        # Zip Slip indicator
        if "ZipEntry;->getName" in data and "getCanonicalPath" not in data:
            pos = data.find("ZipEntry;->getName")
            cls_name, m_name = self._extract_context(data, pos)
            self._add_unique(
                findings, seen, ("zipslip", dex_name, cls_name),
                Finding(
                    check_id="STA-DEX-FILEOPS",
                    title="Potential Zip Slip / Path Traversal in Archive Extraction",
                    category="MASVS-CODE",
                    tab_index=7,
                    severity=Severity.HIGH,
                    status=CheckStatus.NEEDS_REVIEW,
                    automation_level=AutomationLevel.ASSISTED,
                    source_file=dex_name,
                    class_name=cls_name,
                    method_name=m_name,
                    cwe_id="CWE-22",
                    description="ZipEntry.getName() is referenced without getCanonicalPath() boundary validation in the same DEX.",
                    evidence=f"File: {dex_name} | Class: {cls_name or 'Unknown'} | ZipEntry;->getName without getCanonicalPath",
                    remediation="Canonicalize destination paths and verify canonicalDest.startsWith(canonicalTargetDir + File.separator).",
                ),
            )

        # World-readable / writable file mode
        for mode_const in ("MODE_WORLD_READABLE", "MODE_WORLD_WRITEABLE"):
            if mode_const in data:
                pos = data.find(mode_const)
                cls_name, m_name = self._extract_context(data, pos)
                self._add_unique(
                    findings, seen, ("world_mode", mode_const, cls_name),
                    Finding(
                        check_id="STA-DEX-FILEOPS",
                        title=f"Deprecated World-Accessible File Mode Reference ({mode_const})",
                        category="MASVS-STORAGE",
                        tab_index=2,
                        severity=Severity.HIGH,
                        status=CheckStatus.NEEDS_REVIEW,
                        automation_level=AutomationLevel.ASSISTED,
                        source_file=dex_name,
                        class_name=cls_name,
                        method_name=m_name,
                        cwe_id="CWE-732",
                        description=f"Reference to deprecated {mode_const} detected in DEX.",
                        evidence=f"File: {dex_name} | Class: {cls_name or 'Unknown'} | Symbol: {mode_const}",
                        remediation="Use Context.MODE_PRIVATE and share files exclusively via scoped FileProvider URIs.",
                    ),
                )
        return findings

    def _audit_auth_and_storage_indicators(self, dex_name: str, data: str, seen: set[tuple]) -> List[Finding]:
        findings: List[Finding] = []
        # Clipboard & Keyboard caching & WebView debugging indicators
        if "ClipboardManager" in data and ("setPrimaryClip" in data or "setText" in data):
            pos = data.find("ClipboardManager")
            cls_name, m_name = self._extract_context(data, pos)
            self._add_unique(
                findings, seen, ("clipboard", dex_name, cls_name),
                Finding(
                    check_id="STA-DEX-STORAGE",
                    title="Clipboard Write Operation Detected (ClipboardManager)",
                    category="MASVS-STORAGE",
                    tab_index=2,
                    severity=Severity.LOW,
                    status=CheckStatus.NEEDS_REVIEW,
                    automation_level=AutomationLevel.ASSISTED,
                    source_file=dex_name,
                    class_name=cls_name,
                    method_name=m_name,
                    cwe_id="CWE-200",
                    description="Application writes to the shared Android clipboard; verify secrets, OTPs, and tokens are not copied without ClipDescription.EXTRA_IS_SENSITIVE.",
                    evidence=f"File: {dex_name} | Class: {cls_name or 'Unknown'} | ClipboardManager write",
                    remediation="Avoid copying credentials/OTPs to clipboard or mark ClipData extras with EXTRA_IS_SENSITIVE on Android 13+.",
                ),
            )

        # Refresh token / remember-me persistence in unencrypted SharedPreferences indicator
        if "SharedPreferences" in data and "EncryptedSharedPreferences" not in data:
            token_markers = [t for t in ("refresh_token", "remember_me", "session_token", "auth_token") if t in data.lower()]
            if token_markers:
                pos = data.find("SharedPreferences")
                cls_name, m_name = self._extract_context(data, pos)
                self._add_unique(
                    findings, seen, ("auth_session_prefs", dex_name, cls_name),
                    Finding(
                        check_id="STA-DEX-AUTH",
                        title="Session / Refresh Token Keys Co-located With SharedPreferences",
                        category="MASVS-AUTH",
                        tab_index=4,
                        severity=Severity.MEDIUM,
                        status=CheckStatus.NEEDS_REVIEW,
                        automation_level=AutomationLevel.ASSISTED,
                        source_file=dex_name,
                        class_name=cls_name,
                        method_name=m_name,
                        cwe_id="CWE-522",
                        description="Session, refresh-token, or remember-me keys appear alongside standard SharedPreferences without EncryptedSharedPreferences.",
                        evidence=f"File: {dex_name} | Markers: {', '.join(token_markers)}",
                        remediation="Persist session and refresh tokens inside EncryptedSharedPreferences backed by AndroidKeyStore and clear on logout.",
                    ),
                )

        if "setWebContentsDebuggingEnabled" in data:
            pos = data.find("setWebContentsDebuggingEnabled")
            cls_name, m_name = self._extract_context(data, pos)
            self._add_unique(
                findings, seen, ("webview_debug", dex_name, cls_name),
                Finding(
                    check_id="AND-PLAT-03",
                    title="WebView Remote Debugging API Referenced",
                    category="MASVS-PLATFORM",
                    tab_index=6,
                    severity=Severity.MEDIUM,
                    status=CheckStatus.NEEDS_REVIEW,
                    automation_level=AutomationLevel.ASSISTED,
                    source_file=dex_name,
                    class_name=cls_name,
                    method_name=m_name,
                    cwe_id="CWE-489",
                    description="WebView.setWebContentsDebuggingEnabled() detected; confirm it is gated strictly to debug builds.",
                    evidence=f"File: {dex_name} | Class: {cls_name or 'Unknown'} | setWebContentsDebuggingEnabled",
                    remediation="Wrap WebView.setWebContentsDebuggingEnabled(true) inside BuildConfig.DEBUG checks.",
                ),
            )

        if "onReceivedSslError" in data and "SslErrorHandler;->proceed" in data:
            pos = data.find("onReceivedSslError")
            cls_name, m_name = self._extract_context(data, pos)
            self._add_unique(
                findings, seen, ("ssl_proceed", dex_name, cls_name),
                Finding(
                    check_id="AND-NETW-02",
                    title="WebView Ignores TLS Errors via SslErrorHandler.proceed()",
                    category="MASVS-NETWORK",
                    tab_index=5,
                    severity=Severity.CRITICAL,
                    status=CheckStatus.FAIL,
                    analysis_type=AnalysisType.STATIC,
                    source_file=dex_name,
                    class_name=cls_name,
                    method_name=m_name,
                    cwe_id="CWE-295",
                    description="WebViewClient.onReceivedSslError invokes SslErrorHandler.proceed(), bypassing TLS certificate validation.",
                    evidence=f"File: {dex_name} | Class: {cls_name or 'Unknown'} | SslErrorHandler;->proceed",
                    remediation="Call handler.cancel() in onReceivedSslError() and surface a TLS error screen to the user.",
                ),
            )
        return findings

    def _audit_privacy_and_logging(self, dex_name: str, data: str, seen: set[tuple]) -> List[Finding]:
        findings: List[Finding] = []
        hw_markers = [
            m for m in ("getDeviceId", "getImei", "getSubscriberId", "getMacAddress", "android_id")
            if m in data
        ]
        if hw_markers:
            self._add_unique(
                findings, seen, ("privacy_hwid", dex_name),
                Finding(
                    check_id="STA-DEX-PRIVACY",
                    title="Persistent Device / Hardware Identifier API References",
                    category="MASVS-PRIVACY",
                    tab_index=9,
                    severity=Severity.MEDIUM,
                    status=CheckStatus.NEEDS_REVIEW,
                    automation_level=AutomationLevel.ASSISTED,
                    source_file=dex_name,
                    cwe_id="CWE-359",
                    description="DEX references hardware or persistent device identifiers that can enable cross-app fingerprinting.",
                    evidence=f"File: {dex_name} | Matched APIs: {', '.join(hw_markers)}",
                    remediation="Use resettable app-scoped UUIDs or user-resettable Advertising ID with explicit consent.",
                ),
            )

        # Sensitive logging indicators
        if ("Landroid/util/Log;->" in data or "printStackTrace" in data) and any(
            kw in data.lower() for kw in ("password", "authorization", "access_token", "sessionid")
        ):
            self._add_unique(
                findings, seen, ("sensitive_log", dex_name),
                Finding(
                    check_id="STA-DEX-LOGGING",
                    title="Sensitive Keyword References Co-located With Logging/StackTrace APIs",
                    category="Logging, Crash Reporting and Alerting",
                    tab_index=13,
                    severity=Severity.MEDIUM,
                    status=CheckStatus.NEEDS_REVIEW,
                    automation_level=AutomationLevel.ASSISTED,
                    source_file=dex_name,
                    cwe_id="CWE-532",
                    description="Application logs or stack traces may expose credentials or session tokens; inspect logging call sites.",
                    evidence=redact_sensitive_text(f"File: {dex_name} | Logging APIs present alongside credential/token strings."),
                    remediation="Redact PII, credentials, and tokens before logging or forwarding crash telemetry.",
                ),
            )
        return findings
