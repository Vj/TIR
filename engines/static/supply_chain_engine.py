"""Enhanced Third-Party SDK, Dependency Risk, and CycloneDX / SPDX SBOM Engine (Section 13)."""
import datetime
import hashlib
import json
import re
import urllib.error
import urllib.request
import uuid
import zipfile
from pathlib import Path
from typing import Any, Dict, List, Optional, Tuple

from core.models import AnalysisType, AutomationLevel, CheckStatus, Confidence, Finding, Severity


VULN_DB_TIMESTAMP = "2026-12-01T00:00:00Z"

# Offline curated advisory hints; matches are reported conservatively as Dependency Risk (NEEDS_REVIEW),
# never as confirmed exploitable app vulnerabilities.
_OFFLINE_ADVISORIES: Dict[str, Dict[str, Any]] = {
    "com.squareup.okhttp3:okhttp": {
        "fixed_below": (4, 9, 2),
        "cves": ["CVE-2021-0341"],
        "severity": Severity.MEDIUM,
        "summary": "Older OkHttp versions had certificate hostname validation / redirect edge cases.",
    },
    "com.squareup.okhttp:okhttp": {
        "fixed_below": (3, 0, 0),
        "cves": ["CVE-2016-2402"],
        "severity": Severity.HIGH,
        "summary": "Legacy OkHttp 2.x branch is unmaintained and exposed to certificate pinning bypass issues.",
    },
    "com.squareup.retrofit2:retrofit": {
        "fixed_below": (2, 5, 0),
        "cves": ["CVE-2018-1000850"],
        "severity": Severity.HIGH,
        "summary": "Retrofit < 2.5.0 allowed path traversal via unvalidated @Path parameters.",
    },
    "com.google.code.gson:gson": {
        "fixed_below": (2, 8, 9),
        "cves": ["CVE-2022-25647"],
        "severity": Severity.MEDIUM,
        "summary": "Gson < 2.8.9 had WriteReplace/internal-class deserialization DoS risks.",
    },
    "org.apache.cordova:framework": {
        "fixed_below": (10, 1, 1),
        "cves": ["CVE-2020-11991", "CVE-2022-25647"],
        "severity": Severity.HIGH,
        "summary": "Older Apache Cordova Android versions allowed bridge/allow-list bypasses.",
    },
    "com.fasterxml.jackson.core:jackson-databind": {
        "fixed_below": (2, 14, 0),
        "cves": ["CVE-2022-42003", "CVE-2022-42004"],
        "severity": Severity.HIGH,
        "summary": "Older Jackson Databind versions had deep-nesting / polymorphic deserialization issues.",
    },
    "org.bouncycastle:bcprov-jdk15on": {
        "fixed_below": (1, 70, 0),
        "cves": ["CVE-2020-28052"],
        "severity": Severity.HIGH,
        "summary": "Older BouncyCastle releases had OpenBSDBCrypt / ASN.1 parsing weaknesses.",
    },
    "com.google.protobuf:protobuf-java": {
        "fixed_below": (3, 21, 7),
        "cves": ["CVE-2022-3171"],
        "severity": Severity.MEDIUM,
        "summary": "Protobuf-java < 3.21.7 was susceptible to parsing DoS on crafted untrusted payloads.",
    },
    "commons-io:commons-io": {
        "fixed_below": (2, 7, 0),
        "cves": ["CVE-2021-29425"],
        "severity": Severity.MEDIUM,
        "summary": "Commons IO < 2.7 had FileNameUtils.normalize path traversal edge cases.",
    },
    "org.yaml:snakeyaml": {
        "fixed_below": (2, 0, 0),
        "cves": ["CVE-2022-1471"],
        "severity": Severity.HIGH,
        "summary": "SnakeYAML < 2.0 permitted unsafe constructor deserialization by default.",
    },
    "com.alibaba:fastjson": {
        "fixed_below": (1, 2, 83),
        "cves": ["CVE-2022-25845"],
        "severity": Severity.CRITICAL,
        "summary": "Fastjson < 1.2.83 allowed AutoType deserialization bypasses.",
    },
    "io.netty:netty-codec-http": {
        "fixed_below": (4, 1, 100),
        "cves": ["CVE-2023-44487"],
        "severity": Severity.MEDIUM,
        "summary": "Older Netty HTTP/2 codec versions were vulnerable to rapid-reset DoS.",
    },
    "net.zetetic:android-database-sqlcipher": {
        "fixed_below": (4, 5, 0),
        "cves": ["CVE-2022-35737"],
        "severity": Severity.MEDIUM,
        "summary": "Older SQLCipher builds embedded older SQLite engines with memory-safety fixes in newer releases.",
    },
}

_SDK_CATALOG: List[Tuple[str, str, str, str]] = [
    ("Lokhttp3/", "Square OkHttp3", "Networking", "Apache-2.0"),
    ("Lcom/squareup/okhttp/", "Square OkHttp 2.x (Legacy)", "Networking", "Apache-2.0"),
    ("Lretrofit2/", "Square Retrofit2", "Networking", "Apache-2.0"),
    ("Lcom/google/gson/", "Google Gson", "Serialization", "Apache-2.0"),
    ("Lcom/squareup/moshi/", "Square Moshi", "Serialization", "Apache-2.0"),
    ("Lcom/google/firebase/analytics/", "Firebase Analytics", "Analytics / Telemetry", "Apache-2.0"),
    ("Lcom/google/android/gms/ads/", "Google AdMob / Ads SDK", "Advertising", "Proprietary"),
    ("Lcom/facebook/appevents/", "Meta / Facebook App Events", "Analytics / Tracker", "Facebook Platform"),
    ("Lcom/appsflyer/", "AppsFlyer Attribution SDK", "Analytics / Tracker", "Proprietary"),
    ("Lcom/mixpanel/", "Mixpanel Analytics", "Analytics / Tracker", "Apache-2.0"),
    ("Lio/sentry/", "Sentry Crash Reporting", "Crash Reporting", "MIT"),
    ("Lcom/crashlytics/", "Crashlytics", "Crash Reporting", "Proprietary"),
]


def _parse_version_tuple(version_str: Optional[str]) -> Optional[Tuple[int, ...]]:
    if not version_str:
        return None
    nums = re.findall(r"\d+", version_str)
    if not nums:
        return None
    return tuple(int(n) for n in nums[:3])


class SupplyChainEngine:
    """Extract Maven/DEX/native inventory, evaluate conservative CVE risk hints, and emit CycloneDX/SPDX SBOMs."""

    def __init__(self, apk_path: str):
        self.apk_path = apk_path

    def collect_components(self) -> List[Dict[str, Any]]:
        components: List[Dict[str, Any]] = []
        seen_keys: set[str] = set()

        try:
            with zipfile.ZipFile(self.apk_path, "r") as zf:
                names = zf.namelist()
                # 1. Maven pom.properties
                for name in sorted(names):
                    if name.startswith("META-INF/maven/") and name.endswith("/pom.properties"):
                        props: Dict[str, str] = {}
                        for line in zf.read(name).decode("utf-8", errors="replace").splitlines():
                            if "=" in line and not line.lstrip().startswith("#"):
                                k, v = line.split("=", 1)
                                props[k.strip()] = v.strip()
                        gid = props.get("groupId", "unknown")
                        aid = props.get("artifactId")
                        ver = props.get("version")
                        if aid:
                            coord = f"{gid}:{aid}"
                            if coord not in seen_keys:
                                seen_keys.add(coord)
                                components.append({
                                    "name": coord,
                                    "version": ver,
                                    "purl": f"pkg:maven/{gid}/{aid}" + (f"@{ver}" if ver else ""),
                                    "category": "Maven Dependency",
                                    "license": "Unknown (verify POM)",
                                    "provenance": name,
                                })

                # 2. AndroidX / Kotlin META-INF/*.version files
                for name in sorted(names):
                    if name.startswith("META-INF/") and name.endswith(".version"):
                        ver = zf.read(name).decode("utf-8", errors="replace").strip()
                        coord = name.removeprefix("META-INF/").removesuffix(".version").replace("_", ":")
                        if coord not in seen_keys:
                            seen_keys.add(coord)
                            components.append({
                                "name": coord,
                                "version": ver or None,
                                "purl": f"pkg:maven/{coord.replace(':', '/')}" + (f"@{ver}" if ver else ""),
                                "category": "AndroidX/Jetpack Artifact",
                                "license": "Apache-2.0",
                                "provenance": name,
                            })

                # 3. DEX SDK fingerprints (Analytics / Ads / Trackers / Crash / Networking)
                dex_combined = "".join(
                    zf.read(n).decode("latin-1", errors="ignore")
                    for n in names
                    if re.fullmatch(r"classes(?:\d+)?\.dex", n)
                )
                for marker, label, category, license_name in _SDK_CATALOG:
                    if marker in dex_combined and label not in seen_keys:
                        seen_keys.add(label)
                        components.append({
                            "name": label,
                            "version": None,
                            "purl": None,
                            "category": category,
                            "license": license_name,
                            "provenance": f"DEX namespace ({marker})",
                        })

                # 4. Native shared libraries
                for name in sorted(n for n in names if n.startswith("lib/") and n.endswith(".so")):
                    digest = hashlib.sha256(zf.read(name)).hexdigest()
                    components.append({
                        "name": name,
                        "version": None,
                        "purl": None,
                        "category": "Native Library",
                        "license": "Unknown",
                        "sha256": digest,
                        "provenance": "ELF Binary",
                    })
        except (OSError, zipfile.BadZipFile):
            pass

        return components

    @staticmethod
    def query_osv_batch(components: List[Dict[str, Any]], timeout: int = 6) -> Dict[str, List[str]]:
        """Optional online OSV.dev batch lookup for versioned Maven coordinates; fails softly offline."""
        versioned = [
            c for c in components
            if c.get("version") and ":" in str(c.get("name", ""))
        ][:100]
        if not versioned:
            return {}
        payload = json.dumps({
            "queries": [
                {"package": {"name": c["name"], "ecosystem": "Maven"}, "version": c["version"]}
                for c in versioned
            ]
        }).encode("utf-8")
        req = urllib.request.Request(
            "https://api.osv.dev/v1/querybatch",
            data=payload,
            headers={"Content-Type": "application/json"},
            method="POST",
        )
        try:
            with urllib.request.urlopen(req, timeout=timeout) as resp:
                data = json.loads(resp.read(1048576).decode("utf-8", errors="replace"))
        except Exception:
            return {}
        matches: Dict[str, List[str]] = {}
        for comp, res in zip(versioned, data.get("results", [])):
            vulns = [v.get("id") for v in (res or {}).get("vulns", []) if isinstance(v, dict) and v.get("id")]
            if vulns:
                matches[f"{comp['name']}:{comp['version']}"] = vulns
        return matches

    def audit(self, online_cve: bool = False) -> List[Finding]:
        components = self.collect_components()
        findings: List[Finding] = []
        if not components:
            return findings

        tracker_sdks = [c for c in components if "Analytics" in c["category"] or "Advertising" in c["category"] or "Tracker" in c["category"]]
        if tracker_sdks:
            findings.append(Finding(
                check_id="STA-SUPPLY-TRACKERS",
                title=f"Embedded Analytics / Advertising / Tracker SDKs Identified ({len(tracker_sdks)})",
                category="Supply Chain and Third-party SDKs",
                tab_index=12,
                severity=Severity.LOW,
                status=CheckStatus.NEEDS_REVIEW,
                automation_level=AutomationLevel.ASSISTED,
                description="Third-party analytics, advertising, or attribution SDKs were identified; verify user consent, data minimization, and privacy disclosures.",
                evidence="\n".join(f"- {c['name']} ({c['category']}, {c['provenance']})" for c in tracker_sdks),
                remediation="Ensure tracker SDK initialization respects user consent and strips sensitive PII payloads.",
            ))

        osv_hits = self.query_osv_batch(components) if online_cve else {}
        seen_cve_components: set[str] = set()

        # Conservative CVE / Outdated version correlation
        for comp in components:
            advisory = _OFFLINE_ADVISORIES.get(comp["name"])
            comp_key = f"{comp['name']}:{comp.get('version') or 'unknown'}"
            online_ids = osv_hits.get(comp_key, [])
            ver_tuple = _parse_version_tuple(comp.get("version"))
            offline_hit = bool(advisory and ver_tuple and ver_tuple < advisory["fixed_below"])
            if not offline_hit and not online_ids:
                continue
            if comp_key in seen_cve_components:
                continue
            seen_cve_components.add(comp_key)
            cves = sorted(set((advisory["cves"] if offline_hit else []) + online_ids))
            sev = advisory["severity"] if offline_hit else Severity.MEDIUM
            summary = advisory["summary"] if offline_hit else "OSV advisory database reported known vulnerabilities for this dependency version."
            rec_ver = ".".join(map(str, advisory["fixed_below"])) if offline_hit else "latest patched release"
            findings.append(Finding(
                check_id="STA-SUPPLY-CVE",
                title=f"Dependency Risk (Outdated Version): {comp['name']} {comp.get('version') or ''}".strip(),
                category="Supply Chain and Third-party SDKs",
                tab_index=12,
                severity=sev,
                status=CheckStatus.NEEDS_REVIEW,
                automation_level=AutomationLevel.ASSISTED,
                confidence=Confidence.MEDIUM,
                affected_component=comp_key,
                source_file=comp["provenance"],
                description=(
                    f"{summary} Vulnerable dependency versions indicate dependency risk and require "
                    "reachability validation rather than automatic classification as an exploitable app vulnerability."
                ),
                evidence=(
                    f"Component: {comp['name']}\nDetected Version: {comp.get('version') or 'unknown'}\n"
                    f"Advisory IDs: {', '.join(cves)}\n"
                    f"Recommended Minimum Version: {rec_ver}\n"
                    f"Advisory DB Timestamp: {VULN_DB_TIMESTAMP}"
                ),
                remediation=f"Upgrade {comp['name']} to >= {rec_ver} and verify reachability.",
                metadata={"cves": cves, "vuln_db_timestamp": VULN_DB_TIMESTAMP, "online_osv": bool(online_ids)},
            ))

        return findings

    def export_cyclonedx(self, app_name: str, package_name: str, version: str, output_path: str) -> Path:
        """Export SBOM in CycloneDX 1.5 JSON format."""
        components = self.collect_components()
        cdx = {
            "bomFormat": "CycloneDX",
            "specVersion": "1.5",
            "serialNumber": f"urn:uuid:{uuid.uuid4()}",
            "version": 1,
            "metadata": {
                "timestamp": datetime.datetime.now(datetime.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
                "tools": [{"vendor": "TIR", "name": "TIR SupplyChainEngine", "version": "1.0.0"}],
                "component": {
                    "type": "application",
                    "name": package_name or app_name,
                    "version": version or "unknown",
                },
                "properties": [{"name": "tir:vuln_db_timestamp", "value": VULN_DB_TIMESTAMP}],
            },
            "components": [
                {
                    "type": "library",
                    "name": c["name"],
                    "version": c.get("version") or "unknown",
                    **({"purl": c["purl"]} if c.get("purl") else {}),
                    **({"hashes": [{"alg": "SHA-256", "content": c["sha256"]}]} if c.get("sha256") else {}),
                    "properties": [
                        {"name": "tir:category", "value": c["category"]},
                        {"name": "tir:provenance", "value": c["provenance"]},
                        {"name": "tir:license", "value": c.get("license", "Unknown")},
                    ],
                }
                for c in components
            ],
        }
        out = Path(output_path).resolve()
        out.parent.mkdir(parents=True, exist_ok=True)
        out.write_text(json.dumps(cdx, indent=2) + "\n", encoding="utf-8")
        return out

    def export_spdx(self, app_name: str, package_name: str, version: str, output_path: str) -> Path:
        """Export SBOM in SPDX 2.3 JSON format."""
        components = self.collect_components()
        doc_ns = f"https://tir.local/spdx/{uuid.uuid4()}"
        spdx = {
            "spdxVersion": "SPDX-2.3",
            "dataLicense": "CC0-1.0",
            "SPDXID": "SPDXRef-DOCUMENT",
            "name": f"{package_name or app_name}-{version or 'unknown'}",
            "documentNamespace": doc_ns,
            "creationInfo": {
                "created": datetime.datetime.now(datetime.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
                "creators": ["Tool: TIR-1.0.0"],
                "comment": f"Advisory DB timestamp: {VULN_DB_TIMESTAMP}",
            },
            "packages": [
                {
                    "SPDXID": f"SPDXRef-Package-{idx}",
                    "name": c["name"],
                    "versionInfo": c.get("version") or "NOASSERTION",
                    "downloadLocation": "NOASSERTION",
                    "filesAnalyzed": False,
                    "licenseConcluded": c.get("license") or "NOASSERTION",
                    "comment": f"Category: {c['category']} | Provenance: {c['provenance']}",
                    **(
                        {"checksums": [{"algorithm": "SHA256", "checksumValue": c["sha256"]}]}
                        if c.get("sha256")
                        else {}
                    ),
                }
                for idx, c in enumerate(components, 1)
            ],
        }
        out = Path(output_path).resolve()
        out.parent.mkdir(parents=True, exist_ok=True)
        out.write_text(json.dumps(spdx, indent=2) + "\n", encoding="utf-8")
        return out
