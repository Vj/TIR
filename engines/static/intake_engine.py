"""APK, Split APK (.apks/.xapk/directory), and Android App Bundle (.aab) intake & attack-surface inventory."""
import hashlib
import os
import re
import shutil
import tempfile
import zipfile
from pathlib import Path
from typing import Any, Dict, List, Optional
import xml.etree.ElementTree as ET

from core.models import AnalysisType, CheckStatus, Confidence, Finding, Severity
from core.security import safe_run_command
from engines.static.metadata_extractor import APKMetadataExtractor


ANDROID_NS = "{http://schemas.android.com/apk/res/android}"


class IntakeEngine:
    """Inspect package containers (APK, Split APK bundles, AAB) and build pre-scan inventory."""

    def __init__(self, target_path: str):
        self.target_path = os.path.abspath(target_path)

    @staticmethod
    def _sha256_file(path: str) -> str:
        digest = hashlib.sha256()
        with open(path, "rb") as stream:
            for chunk in iter(lambda: stream.read(65536), b""):
                digest.update(chunk)
        return digest.hexdigest()

    @staticmethod
    def _sha512_file(path: str) -> str:
        digest = hashlib.sha512()
        with open(path, "rb") as stream:
            for chunk in iter(lambda: stream.read(65536), b""):
                digest.update(chunk)
        return digest.hexdigest()

    def resolve_container(self, temp_dir: Optional[str] = None) -> Dict[str, Any]:
        """Resolve an APK, Split APK directory, .apks/.xapk bundle, or .aab into an analyzable base APK + inventory."""
        path = Path(self.target_path)
        if path.is_dir():
            apks = sorted(str(p) for p in path.glob("*.apk"))
            if not apks:
                raise ValueError(f"No .apk files found inside split APK directory: {path}")
            base_apk = next((p for p in apks if os.path.basename(p).lower() == "base.apk"), apks[0])
            return {
                "package_type": "Split APK Directory",
                "primary_apk": base_apk,
                "split_apks": [os.path.basename(p) for p in apks],
                "container_sha256": self._sha256_file(base_apk),
                "container_sha512": self._sha512_file(base_apk),
            }

        suffix = path.suffix.lower()
        if suffix in (".apks", ".xapk"):
            container_256 = self._sha256_file(str(path))
            container_512 = self._sha512_file(str(path))
            with zipfile.ZipFile(path, "r") as zf:
                apk_members = sorted(m for m in zf.namelist() if m.lower().endswith(".apk"))
                if not apk_members:
                    raise ValueError(f"No APK entries found in split bundle: {path}")
                base_member = next(
                    (m for m in apk_members if os.path.basename(m).lower() in ("base-master.apk", "base.apk")),
                    apk_members[0],
                )
                extracted_apk = None
                if temp_dir:
                    os.makedirs(temp_dir, exist_ok=True)
                    extracted_apk = os.path.join(temp_dir, os.path.basename(base_member))
                    with open(extracted_apk, "wb") as out_f:
                        out_f.write(zf.read(base_member))
                return {
                    "package_type": f"Split Bundle ({suffix})",
                    "primary_apk": extracted_apk or str(path),
                    "split_apks": apk_members,
                    "container_sha256": container_256,
                    "container_sha512": container_512,
                }

        if suffix == ".aab":
            container_256 = self._sha256_file(str(path))
            container_512 = self._sha512_file(str(path))
            bundletool_bin = shutil.which("bundletool")
            if bundletool_bin and temp_dir:
                apks_out = os.path.join(temp_dir, "universal.apks")
                res = safe_run_command([
                    bundletool_bin,
                    "build-apks",
                    "--bundle", str(path),
                    "--output", apks_out,
                    "--mode=universal",
                ], timeout=120)
                if res.returncode == 0 and os.path.isfile(apks_out):
                    with zipfile.ZipFile(apks_out, "r") as zf:
                        apk_members = sorted(m for m in zf.namelist() if m.lower().endswith(".apk"))
                        if apk_members:
                            extracted_apk = os.path.join(temp_dir, os.path.basename(apk_members[0]))
                            with open(extracted_apk, "wb") as out_f:
                                out_f.write(zf.read(apk_members[0]))
                            return {
                                "package_type": "Android App Bundle (AAB via bundletool)",
                                "primary_apk": extracted_apk,
                                "split_apks": apk_members,
                                "container_sha256": container_256,
                                "container_sha512": container_512,
                            }
            return {
                "package_type": "Android App Bundle (AAB)",
                "primary_apk": None,
                "split_apks": [],
                "container_sha256": container_256,
                "container_sha512": container_512,
            }

        return {
            "package_type": "APK",
            "primary_apk": str(path),
            "split_apks": [],
            "container_sha256": self._sha256_file(str(path)),
            "container_sha512": self._sha512_file(str(path)),
        }

    def inspect_aab(self) -> Dict[str, Any]:
        """Inspect an Android App Bundle (.aab) archive structure, modules, native libs, and metadata."""
        info: Dict[str, Any] = {
            "package_type": "Android App Bundle (AAB)",
            "file_size_bytes": os.path.getsize(self.target_path),
            "sha256": self._sha256_file(self.target_path),
            "sha512": self._sha512_file(self.target_path),
            "modules": [],
            "native_libraries": [],
            "dex_files": [],
            "network_security_configs": [],
            "signing_schemes": [],
        }
        with zipfile.ZipFile(self.target_path, "r") as zf:
            names = zf.namelist()
            info["modules"] = sorted({n.split("/")[0] for n in names if "/" in n and not n.startswith("META-INF")})
            info["native_libraries"] = sorted(n for n in names if n.endswith(".so"))
            info["dex_files"] = sorted(n for n in names if n.endswith(".dex"))
            info["network_security_configs"] = sorted(n for n in names if "network_security_config" in n.lower())
            if any(n.startswith("META-INF/") and n.upper().endswith((".RSA", ".DSA", ".EC")) for n in names):
                info["signing_schemes"].append("JAR/v1")
            if "base/manifest/AndroidManifest.xml" in names:
                raw_pb = zf.read("base/manifest/AndroidManifest.xml").decode("latin-1", errors="ignore")
                perms = sorted(set(re.findall(r"android\.permission\.[A-Z0-9_]+", raw_pb)))
                pkgs = re.findall(r"[a-z][a-z0-9_]*(?:\.[a-z0-9_]+){2,}", raw_pb)
                info["permissions"] = perms
                if pkgs:
                    info["inferred_package_name"] = pkgs[0]
        return info

    @staticmethod
    def build_attack_surface_inventory(
        apk_path: str,
        manifest_str: str,
        metadata: Dict[str, Any],
        dynamic_targets: Optional[Dict[str, Any]] = None,
    ) -> Dict[str, Any]:
        """Build complete pre-assessment attack surface inventory and tamper/modification checks."""
        meta_ext = APKMetadataExtractor(apk_path).extract_metadata()
        app_name = metadata.get("package_name") or "Unknown"
        exported_components: Dict[str, List[str]] = {
            "activities": [],
            "services": [],
            "receivers": [],
            "providers": [],
        }
        try:
            root = ET.fromstring(manifest_str)
            app_elem = root.find("application")
            if app_elem is not None:
                label = app_elem.attrib.get(ANDROID_NS + "label")
                if label and not label.startswith("@"):
                    app_name = label
                for tag, key in (
                    ("activity", "activities"),
                    ("activity-alias", "activities"),
                    ("service", "services"),
                    ("receiver", "receivers"),
                    ("provider", "providers"),
                ):
                    for elem in app_elem.findall(tag):
                        name = elem.attrib.get(ANDROID_NS + "name", "")
                        raw_exp = elem.attrib.get(ANDROID_NS + "exported")
                        is_exp = (raw_exp.lower() == "true") if raw_exp is not None else bool(elem.findall("intent-filter"))
                        if name and is_exp:
                            exported_components[key].append(name)
        except ET.ParseError:
            pass

        native_libraries: List[str] = []
        network_configs: List[str] = []
        suspicious_entries: List[str] = []
        try:
            with zipfile.ZipFile(apk_path, "r") as zf:
                names = zf.namelist()
                native_libraries = sorted(n for n in names if n.startswith("lib/") and n.endswith(".so"))
                network_configs = sorted(n for n in names if "network_security_config" in n.lower() and n.endswith(".xml"))
                for n in names:
                    lower = n.lower()
                    if any(marker in lower for marker in ("frida", "xposed", "substrate", "debug_key", "testkey")):
                        suspicious_entries.append(n)
        except (OSError, zipfile.BadZipFile):
            pass

        sbom_names = sorted({
            str(row.get("name"))
            for row in (dynamic_targets or {}).get("sbom", [])
            if isinstance(row, dict) and row.get("name") and not str(row.get("name")).startswith("lib/")
        })

        return {
            "app_name": app_name,
            "package_name": metadata.get("package_name"),
            "version_name": metadata.get("version_name"),
            "version_code": metadata.get("version_code"),
            "min_sdk": metadata.get("min_sdk"),
            "target_sdk": metadata.get("target_sdk"),
            "file_size": meta_ext.get("file_size_human"),
            "sha256": meta_ext.get("sha256"),
            "sha512": meta_ext.get("sha512"),
            "signing_schemes": meta_ext.get("signing_schemes", []),
            "certificate": meta_ext.get("certificate", {}),
            "exported_components": exported_components,
            "deep_links": (dynamic_targets or {}).get("deep_links", []),
            "network_security_configs": network_configs,
            "native_libraries": native_libraries,
            "embedded_sdks": sbom_names,
            "suspicious_package_indicators": suspicious_entries,
        }

    @staticmethod
    def audit_intake_findings(inventory: Dict[str, Any]) -> List[Finding]:
        """Emit intake findings for missing/weak signing schemes and suspicious package modifications."""
        findings: List[Finding] = []
        schemes = inventory.get("signing_schemes", [])
        if not schemes:
            findings.append(Finding(
                check_id="AND-RECON-01",
                title="APK Lacks Verifiable Signing Scheme",
                category="Information Gathering and Static Setup",
                tab_index=1,
                severity=Severity.HIGH,
                status=CheckStatus.FAIL,
                analysis_type=AnalysisType.STATIC,
                description="No v1, v2, v3, or v4 APK signing metadata was detected.",
                evidence=f"SHA-256: {inventory.get('sha256')}",
                remediation="Sign release APKs with APK Signature Scheme v2/v3.",
            ))
        elif schemes == ["v1"]:
            findings.append(Finding(
                check_id="AND-RECON-01",
                title="APK Uses Legacy v1 Signing Only (Missing v2/v3)",
                category="Information Gathering and Static Setup",
                tab_index=1,
                severity=Severity.MEDIUM,
                status=CheckStatus.FAIL,
                analysis_type=AnalysisType.STATIC,
                description="APK is signed only with JAR v1 signature without whole-file v2/v3 protection.",
                evidence=f"Detected schemes: {', '.join(schemes)}",
                remediation="Enable APK Signature Scheme v2 and v3 in release signing configuration.",
            ))
        else:
            findings.append(Finding(
                check_id="AND-RECON-01",
                title="APK Signing Scheme & Integrity Baseline Recorded",
                category="Information Gathering and Static Setup",
                tab_index=1,
                severity=Severity.INFO,
                status=CheckStatus.PASS,
                analysis_type=AnalysisType.STATIC,
                description="Verified APK hashes and active signing schemes.",
                evidence=(
                    f"Schemes: {', '.join(schemes)}\n"
                    f"SHA-256: {inventory.get('sha256')}\n"
                    f"SHA-512: {inventory.get('sha512')}"
                ),
            ))

        # Check for Android Debug Signing Certificate (CN=Android Debug)
        cert_info = inventory.get("certificate") or {}
        dn_text = f"{cert_info.get('subject', '')} {cert_info.get('issuer', '')}".lower()
        if "cn=android debug" in dn_text or "o=android" in dn_text:
            findings.append(Finding(
                check_id="AND-RECON-01",
                title="APK Signed with Android Debug Certificate",
                category="Information Gathering and Static Setup",
                tab_index=1,
                severity=Severity.HIGH,
                status=CheckStatus.FAIL,
                analysis_type=AnalysisType.STATIC,
                source_file="META-INF/",
                cwe_id="CWE-295",
                description="The APK is signed with a standard Android Debug certificate (CN=Android Debug), which must never be shipped in production.",
                evidence=f"Subject: {cert_info.get('subject')}\nIssuer: {cert_info.get('issuer')}\nSHA-256: {cert_info.get('fingerprint_sha256')}",
                remediation="Sign release APKs using a production release keystore protected via secure CI/CD secrets.",
            ))

        suspicious = inventory.get("suspicious_package_indicators", [])
        if suspicious:
            findings.append(Finding(
                check_id="TIR-INTAKE-01",
                title="Suspicious Package Artifacts or Tamper Indicators Detected",
                category="Information Gathering and Static Setup",
                tab_index=1,
                severity=Severity.HIGH,
                status=CheckStatus.NEEDS_REVIEW,
                analysis_type=AnalysisType.STATIC,
                confidence=Confidence.MEDIUM,
                description="Unexpected instrumentation, debug-key, or test-key artifacts were found inside the APK archive.",
                evidence="\n".join(suspicious[:20]),
                remediation="Verify package provenance against CI/CD build artifacts before proceeding.",
            ))
        return findings
