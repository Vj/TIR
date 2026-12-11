# engines/static/obfuscation_engine.py
import re
import zipfile
from typing import List, Set
from core.models import AutomationLevel, Confidence, Finding, Severity, CheckStatus

_PACKER_SIGNATURES = {
    "Qihoo 360 Jiagu": ("libjiagu.so", "libjiagu_art.so", "com/qihoo/util"),
    "Bangcle / SecNeo": ("libsecexe.so", "libsecmain.so", "libDexHelper.so"),
    "Tencent Legu": ("libshella-", "libshellx-", "com/tencent/StubShell"),
    "Baidu Protect": ("libbaiduprotect.so",),
    "DexGuard": ("com/guardsquare/dexguard",),
}

_RASP_VENDORS = {
    "Promon SHIELD": ("libshield", "com/promon"),
    "Appdome": ("appdome", "libappdome"),
    "Zimperium zDefend": ("com/zimperium", "zdefend"),
    "Approov": ("io/approov", "libapproov"),
    "Guardsquare (DexGuard/iXGuard)": ("com/guardsquare",),
    "Google Play Integrity API": ("com/google/android/play/core/integrity", "IntegrityManager"),
}

class ObfuscationEngine:
    def __init__(self, apk_path: str, package_name: str):
        self.apk_path = apk_path
        self.package_name = package_name.replace(".", "/")
        self.static_confidence = "High"

    def audit_code_obfuscation(self) -> List[Finding]:
        findings: List[Finding] = []

        total_app_classes = 0
        minified_classes = 0
        has_sourcefile_tags = False
        detected_packers: Set[str] = set()
        detected_rasp: Set[str] = set()
        dynamic_loaders: Set[str] = set()
        reflection_calls = 0

        class_regex = re.compile(rf"L{re.escape(self.package_name)}/([a-zA-Z0-9_\$]+);")

        with zipfile.ZipFile(self.apk_path, "r") as z:
            names = z.namelist()
            joined_names = "\n".join(names)
            for packer_name, sigs in _PACKER_SIGNATURES.items():
                if any(sig in joined_names for sig in sigs):
                    detected_packers.add(packer_name)
            for rasp_name, sigs in _RASP_VENDORS.items():
                if any(sig.lower() in joined_names.lower() for sig in sigs):
                    detected_rasp.add(rasp_name)

            dex_files = [f for f in names if f.startswith("classes") and f.endswith(".dex")]

            for dex in dex_files:
                data = z.read(dex)

                # Check for SourceFile debug metadata
                if b"SourceFile" in data:
                    has_sourcefile_tags = True

                # Extract classes belonging specifically to the application's package namespace
                text_content = data.decode("latin-1", errors="ignore")
                for packer_name, sigs in _PACKER_SIGNATURES.items():
                    if any(sig in text_content for sig in sigs):
                        detected_packers.add(packer_name)
                for rasp_name, sigs in _RASP_VENDORS.items():
                    if any(sig in text_content for sig in sigs):
                        detected_rasp.add(rasp_name)
                for loader in ("DexClassLoader", "InMemoryDexClassLoader", "PathClassLoader"):
                    if loader in text_content:
                        dynamic_loaders.add(loader)
                reflection_calls += text_content.count("Ljava/lang/reflect/Method;->invoke")

                matches = class_regex.findall(text_content)

                unique_classes: Set[str] = set(matches)
                for class_name in unique_classes:
                    total_app_classes += 1
                    # Single- or double-character names typically represent ProGuard/R8 renaming (e.g., a, b, c1)
                    if len(class_name.split("$")[-1]) <= 2:
                        minified_classes += 1

        if detected_packers or ("InMemoryDexClassLoader" in dynamic_loaders):
            self.static_confidence = "Low - Packed / Dynamic DEX Loading"
            findings.append(Finding(
                check_id="STA-PACKER-01",
                title="Commercial Packer or Dynamic DEX Loading Detected (Reduced Static Confidence)",
                category="MASVS-RESILIENCE",
                tab_index=8,
                severity=Severity.INFO,
                status=CheckStatus.NEEDS_REVIEW,
                automation_level=AutomationLevel.ASSISTED,
                confidence=Confidence.LOW,
                description=(
                    "APK contains commercial packer or dynamic class-loading indicators. Static DEX findings may be incomplete "
                    "because encrypted/protected payloads load at runtime."
                ),
                evidence=(
                    f"static_confidence={self.static_confidence}\n"
                    f"Packers: {sorted(detected_packers) or 'None'}\n"
                    f"Dynamic Loaders: {sorted(dynamic_loaders) or 'None'}\n"
                    f"Reflection Method.invoke calls: {reflection_calls}"
                ),
                remediation="Complement static analysis with authorized dynamic runtime observation.",
            ))
        elif reflection_calls > 25 or dynamic_loaders:
            self.static_confidence = "Reduced - Reflection / Dynamic Loading"

        if detected_rasp:
            findings.append(Finding(
                check_id="STA-RASP-01",
                title=f"RASP / App Integrity Vendor Indicators Detected ({len(detected_rasp)})",
                category="MASVS-RESILIENCE",
                tab_index=8,
                severity=Severity.INFO,
                status=CheckStatus.PASS,
                description="Identified runtime application self-protection (RASP) or Play Integrity SDK markers as resilience context.",
                evidence="Detected RASP/Integrity Indicators: " + ", ".join(sorted(detected_rasp)),
            ))

        if total_app_classes > 0:
            obfuscation_ratio = (minified_classes / total_app_classes) * 100

            if obfuscation_ratio < 30.0:
                findings.append(Finding(
                    check_id="AND-CODE-07",
                    title="Code Obfuscation Not Detected (ProGuard / R8 Disabled)",
                    category="MASVS-CODE",
                    tab_index=7,
                    severity=Severity.MEDIUM,
                    status=CheckStatus.FAIL,
                    description=(
                        f"Only {minified_classes} of {total_app_classes} application classes ({obfuscation_ratio:.1f}%) "
                        "appear minified. Original class and method names remain easily readable in bytecode."
                    ),
                    evidence=f"Analyzed {total_app_classes} classes in package '{self.package_name}'. Obfuscation score: {obfuscation_ratio:.1f}%",
                    remediation="Enable minifyEnabled true and shrinkResources true in the release buildType within build.gradle."
                ))
            else:
                findings.append(Finding(
                    check_id="AND-CODE-07",
                    title=f"Code Obfuscation Confirmed ({obfuscation_ratio:.1f}% Minification)",
                    category="MASVS-CODE",
                    tab_index=7,
                    severity=Severity.INFO,
                    status=CheckStatus.PASS,
                    description="Application classes are minified and obfuscated with ProGuard or R8.",
                    evidence=f"{minified_classes} of {total_app_classes} classes use shortened names.",
                    remediation=None
                ))

        if has_sourcefile_tags:
            findings.append(Finding(
                check_id="AND-CODE-08",
                title="Debugging Info & SourceFile Identifiers Retained",
                category="MASVS-CODE",
                tab_index=7,
                severity=Severity.LOW,
                status=CheckStatus.NEEDS_REVIEW,
                description="SourceFile attributes were detected in DEX data. Original Java/Kotlin file names may leak in stack traces.",
                evidence="SourceFile debugging tags identified in classes.dex.",
                remediation="Add '-renamesourcefileattribute SourceFile' and '-keepattributes !SourceFile,!LineNumberTable' to proguard-rules.pro."
            ))

        return findings