import json
import struct
import tempfile
import unittest
import zipfile
from pathlib import Path

from core.models import AutomationLevel, CheckStatus
from engines.static.code_resilience_engine import CodeResilienceEngine
from engines.static.dex_analyzer import DexAnalyzer
from engines.static.intake_engine import IntakeEngine
from engines.static.manifest_audit_engine import ManifestAuditEngine
from engines.static.metadata_extractor import APKMetadataExtractor
from engines.static.supply_chain_engine import SupplyChainEngine


def _make_minimal_elf(pie: bool = True, canary: bool = False, rpath: bool = False, unsafe_c: bool = False, jni: bool = False) -> bytes:
    buf = bytearray(b"\x7fELF" + b"\x02\x01\x01" + b"\x00" * 9)
    buf.extend(struct.pack("<H", 3 if pie else 2))
    buf.extend(b"\x00" * 40)
    if canary:
        buf.extend(b"__stack_chk_fail\x00")
    if rpath:
        buf.extend(b"RPATH\x00/tmp/lib\x00")
    if unsafe_c:
        buf.extend(b"\x00strcpy\x00")
    if jni:
        buf.extend(b"\x00JNI_OnLoad\x00Java_com_test_Native_run\x00")
    return bytes(buf)


class TestStaticAndSBOM(unittest.TestCase):
    def test_intake_split_bundle_and_aab(self):
        with tempfile.TemporaryDirectory() as tmp:
            tmp_path = Path(tmp)
            base_apk = tmp_path / "base.apk"
            with zipfile.ZipFile(base_apk, "w") as zf:
                zf.writestr("META-INF/CERT.RSA", b"dummy")
                zf.writestr("classes.dex", b"dex\n035\x00")

            apks_bundle = tmp_path / "bundle.apks"
            with zipfile.ZipFile(apks_bundle, "w") as zf:
                zf.write(base_apk, arcname="splits/base-master.apk")

            aab_file = tmp_path / "app.aab"
            with zipfile.ZipFile(aab_file, "w") as zf:
                zf.writestr("base/manifest/AndroidManifest.xml", b"<manifest/>")
                zf.writestr("base/lib/arm64-v8a/libnative.so", b"\x7fELF")

            resolved = IntakeEngine(str(apks_bundle)).resolve_container(temp_dir=str(tmp_path / "ext"))
            self.assertIn("Split Bundle", resolved["package_type"])
            self.assertTrue(Path(resolved["primary_apk"]).is_file())

            aab_info = IntakeEngine(str(aab_file)).inspect_aab()
            self.assertEqual(aab_info["modules"], ["base"])
            self.assertIn("base/lib/arm64-v8a/libnative.so", aab_info["native_libraries"])

            meta = APKMetadataExtractor(str(base_apk)).extract_metadata()
            self.assertEqual(len(meta["sha256"]), 64)
            self.assertEqual(len(meta["sha512"]), 128)
            self.assertIn("v1", meta["signing_schemes"])

    def test_manifest_audit_positive_and_negative(self):
        vuln_manifest = """<?xml version="1.0" encoding="utf-8"?>
        <manifest xmlns:android="http://schemas.android.com/apk/res/android" package="com.vuln.app">
          <permission android:name="com.vuln.PERM" android:protectionLevel="normal"/>
          <application android:usesCleartextTraffic="true" android:allowBackup="true">
            <activity android:name=".MainActivity" android:launchMode="singleTask"/>
            <service android:name=".ExportedSvc" android:exported="true" android:permission="com.vuln.PERM"/>
            <provider android:name="androidx.core.content.FileProvider" android:exported="false">
              <meta-data android:name="android.support.FILE_PROVIDER_PATHS" android:resource="@xml/file_paths"/>
            </provider>
          </application>
        </manifest>"""

        secure_manifest = """<?xml version="1.0" encoding="utf-8"?>
        <manifest xmlns:android="http://schemas.android.com/apk/res/android" package="com.secure.app">
          <application android:usesCleartextTraffic="false" android:allowBackup="false">
            <activity android:name=".MainActivity" android:launchMode="singleTask" android:taskAffinity=""/>
          </application>
        </manifest>"""

        with tempfile.TemporaryDirectory() as tmp:
            apk_path = Path(tmp) / "test.apk"
            with zipfile.ZipFile(apk_path, "w") as zf:
                zf.writestr("res/xml/file_paths.xml", '<paths><root-path name="root" path="."/></paths>')

            vuln_findings = ManifestAuditEngine(str(apk_path), vuln_manifest).audit()
            vuln_ids = {f.check_id for f in vuln_findings}
            self.assertTrue({"AND-NETW-01", "AND-STOR-05", "STA-MANIFEST-TASK", "STA-MANIFEST-PERM", "STA-MANIFEST-FILEPROVIDER"}.issubset(vuln_ids))

            secure_findings = ManifestAuditEngine(str(apk_path), secure_manifest).audit()
            self.assertEqual(secure_findings, [])

    def test_dex_analyzer_positive_and_negative(self):
        with tempfile.TemporaryDirectory() as tmp:
            vuln_apk = Path(tmp) / "vuln.apk"
            dex_payload = (
                'Lcom/example/CryptoHelper;->encrypt() "MD5" MessageDigest '
                'IvParameterSpec getBytes() "RSA/ECB/PKCS1Padding" '
                'ObjectInputStream;->readObject ZipEntry;->getName '
                'ClipboardManager setPrimaryClip onReceivedSslError SslErrorHandler;->proceed '
                'getImei Landroid/util/Log;->d password'
            )
            with zipfile.ZipFile(vuln_apk, "w") as zf:
                zf.writestr("classes.dex", dex_payload.encode("latin-1"))

            findings = DexAnalyzer(str(vuln_apk)).audit()
            ids = {f.check_id for f in findings}
            self.assertTrue({"STA-DEX-CRYPTO", "STA-DEX-DESERIALIZATION", "STA-DEX-FILEOPS", "STA-DEX-STORAGE", "AND-NETW-02", "STA-DEX-PRIVACY", "STA-DEX-LOGGING"}.issubset(ids))
            crypto_finding = next(f for f in findings if f.check_id == "STA-DEX-CRYPTO")
            self.assertEqual(crypto_finding.class_name, "com.example.CryptoHelper")

            clean_apk = Path(tmp) / "clean.apk"
            with zipfile.ZipFile(clean_apk, "w") as zf:
                zf.writestr("classes.dex", b"Lcom/example/Safe;->ok()V")
            self.assertEqual(DexAnalyzer(str(clean_apk)).audit(), [])

    def test_code_resilience_unsafe_imports_not_confirmed_fail(self):
        with tempfile.TemporaryDirectory() as tmp:
            apk_path = Path(tmp) / "native.apk"
            with zipfile.ZipFile(apk_path, "w") as zf:
                zf.writestr("lib/arm64-v8a/libdemo.so", _make_minimal_elf(pie=False, canary=False, rpath=True, unsafe_c=True, jni=True))

            findings = CodeResilienceEngine(str(apk_path)).audit_tab07_code()
            unsafe_finding = next(f for f in findings if f.check_id == "AND-CODE-05")
            self.assertEqual(unsafe_finding.status, CheckStatus.NEEDS_REVIEW)
            self.assertEqual(unsafe_finding.automation_level, AutomationLevel.ASSISTED)
            self.assertTrue(any(f.check_id == "STA-NATIVE-JNI" for f in findings))
            self.assertTrue(any("RPATH_RUNPATH" in (f.evidence or "") for f in findings))

    def test_supply_chain_sbom_and_cve_conservative(self):
        with tempfile.TemporaryDirectory() as tmp:
            tmp_path = Path(tmp)
            apk_path = tmp_path / "sbom.apk"
            with zipfile.ZipFile(apk_path, "w") as zf:
                zf.writestr(
                    "META-INF/maven/com.squareup.okhttp3/okhttp/pom.properties",
                    "groupId=com.squareup.okhttp3\nartifactId=okhttp\nversion=3.12.0\n",
                )
                zf.writestr("classes.dex", b"Lcom/google/firebase/analytics/FirebaseAnalytics;")

            sc = SupplyChainEngine(str(apk_path))
            findings = sc.audit()
            cve_finding = next(f for f in findings if f.check_id == "STA-SUPPLY-CVE")
            self.assertEqual(cve_finding.status, CheckStatus.NEEDS_REVIEW)
            self.assertIn("CVE-2021-0341", cve_finding.evidence)

            cdx_path = sc.export_cyclonedx("Demo", "com.demo", "1.0", str(tmp_path / "cdx.json"))
            cdx = json.loads(cdx_path.read_text(encoding="utf-8"))
            self.assertEqual(cdx["bomFormat"], "CycloneDX")
            self.assertGreaterEqual(len(cdx["components"]), 2)

            spdx_path = sc.export_spdx("Demo", "com.demo", "1.0", str(tmp_path / "spdx.json"))
            spdx = json.loads(spdx_path.read_text(encoding="utf-8"))
            self.assertEqual(spdx["spdxVersion"], "SPDX-2.3")
            self.assertGreaterEqual(len(spdx["packages"]), 2)


if __name__ == "__main__":
    unittest.main()
