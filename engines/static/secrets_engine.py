"""Cloud & secrets scanner (gitleaks-style regex + Shannon entropy) across DEX, assets, res, and native .so."""
import math
import re
import urllib.error
import urllib.request
import zipfile
from typing import Dict, List, Set

from core.models import AnalysisType, AutomationLevel, CheckStatus, Confidence, Finding, Severity
from core.security import redact_sensitive_text, safe_read_zip_member


_PROVIDER_PATTERNS: Dict[str, re.Pattern] = {
    "AWS Access Key ID": re.compile(r"\bAKIA[0-9A-Z]{16}\b"),
    "Google / Firebase API Key": re.compile(r"\bAIza[0-9A-Za-z_-]{35}\b"),
    "GitHub Personal Access Token": re.compile(r"\b(?:ghp_[A-Za-z0-9]{36}|github_pat_[A-Za-z0-9_]{22,})\b"),
    "Stripe Live Secret Key": re.compile(r"\bsk_live_[0-9A-Za-z]{20,}\b"),
    "Slack Token": re.compile(r"\bxox[baprs]-[0-9A-Za-z-]{10,}\b"),
    "Private Key Block": re.compile(r"-----BEGIN (?:RSA |EC |DSA |OPENSSH )?PRIVATE KEY-----"),
}

_FIREBASE_DB_RE = re.compile(r"https://[A-Za-z0-9-]+\.firebaseio\.com(?:/[^\s\"'<>]*)?", re.IGNORECASE)
_FIREBASE_BUCKET_RE = re.compile(r"(?:gs://[A-Za-z0-9._-]+|https://firebasestorage\.googleapis\.com/v0/b/[A-Za-z0-9._-]+)", re.IGNORECASE)
_ASSIGNMENT_RE = re.compile(r"(?i)(?:api[_-]?secret|client[_-]?secret|auth[_-]?secret|db[_-]?password|signing[_-]?key)\s*[:=]\s*['\"]?([A-Za-z0-9_./+=-]{16,64})")


def shannon_entropy(value: str) -> float:
    if not value:
        return 0.0
    counts: Dict[str, int] = {}
    for ch in value:
        counts[ch] = counts.get(ch, 0) + 1
    length = len(value)
    return -sum((c / length) * math.log2(c / length) for c in counts.values())


class CloudSecretsEngine:
    """Scan DEX, assets, resources, and native libraries for cloud misconfigs and high-entropy secrets."""

    def __init__(self, apk_path: str):
        self.apk_path = apk_path

    def audit(self, verify_cloud: bool = False) -> List[Finding]:
        findings: List[Finding] = []
        secret_hits: List[str] = []
        firebase_dbs: Set[str] = set()
        firebase_buckets: Set[str] = set()
        google_keys: Set[str] = set()
        remote_config_detected = False

        try:
            with zipfile.ZipFile(self.apk_path, "r") as zf:
                for name in zf.namelist():
                    if not (
                        (name.startswith("classes") and name.endswith(".dex"))
                        or name.startswith(("assets/", "res/"))
                        or (name.startswith("lib/") and name.endswith(".so"))
                    ):
                        continue
                    try:
                        raw = safe_read_zip_member(zf, name)
                    except ValueError:
                        continue
                    text = raw.decode("latin-1", errors="ignore")

                    for label, pat in _PROVIDER_PATTERNS.items():
                        for m in pat.findall(text)[:5]:
                            if label == "Google / Firebase API Key":
                                google_keys.add(m)
                            secret_hits.append(f"{label} in {name}: {redact_sensitive_text(m)}")

                    for m in _ASSIGNMENT_RE.findall(text)[:10]:
                        if shannon_entropy(m) >= 3.5:
                            secret_hits.append(f"High-entropy secret assignment in {name} (H={shannon_entropy(m):.2f}): [REDACTED]")

                    for db in _FIREBASE_DB_RE.findall(text):
                        firebase_dbs.add(db.rstrip("/"))
                    for bucket in _FIREBASE_BUCKET_RE.findall(text):
                        firebase_buckets.add(bucket)
                    if "FirebaseRemoteConfig" in text or "firebaseremoteconfig" in text.lower():
                        remote_config_detected = True
        except (OSError, zipfile.BadZipFile):
            return findings

        if secret_hits:
            findings.append(Finding(
                check_id="AND-RECON-04",
                title=f"Cloud / High-Entropy Secret Candidates Detected ({len(secret_hits)})",
                category="Information Gathering and Static Setup",
                tab_index=1,
                severity=Severity.HIGH,
                status=CheckStatus.NEEDS_REVIEW,
                automation_level=AutomationLevel.ASSISTED,
                confidence=Confidence.MEDIUM,
                cwe_id="CWE-798",
                description="Provider-specific secret patterns or high-entropy credential assignments were matched across DEX/assets/resources/native binaries.",
                evidence="\n".join(sorted(set(secret_hits))[:20]),
                remediation="Rotate exposed credentials and move secrets out of client binaries to backend services.",
            ))

        if google_keys:
            findings.append(Finding(
                check_id="STA-CLOUD-GAPI",
                title=f"Google / Firebase API Key Restriction Review ({len(google_keys)} key(s))",
                category="Information Gathering and Static Setup",
                tab_index=1,
                severity=Severity.MEDIUM,
                status=CheckStatus.NEEDS_REVIEW,
                automation_level=AutomationLevel.ASSISTED,
                cwe_id="CWE-200",
                description="Google API keys embedded in client APKs must enforce Android app package/SHA-1 signing restrictions and API allow-lists in Google Cloud Console.",
                evidence=f"Detected {len(google_keys)} AIza* key reference(s) (redacted).",
                remediation="Restrict every Google API key by Android package name + signing certificate SHA-1 and disable unused APIs.",
            ))

        if firebase_dbs:
            extra_notes = []
            status = CheckStatus.NEEDS_REVIEW
            sev = Severity.MEDIUM
            if verify_cloud:
                for db_url in sorted(firebase_dbs)[:5]:
                    probe_url = db_url + "/.json"
                    try:
                        req = urllib.request.Request(probe_url, method="GET")
                        with urllib.request.urlopen(req, timeout=5) as resp:
                            if resp.status == 200:
                                status = CheckStatus.FAIL
                                sev = Severity.CRITICAL
                                extra_notes.append(f"OPEN (HTTP 200): {probe_url}")
                            else:
                                extra_notes.append(f"HTTP {resp.status}: {probe_url}")
                    except urllib.error.HTTPError as err:
                        extra_notes.append(f"HTTP {err.code}: {probe_url}")
                        err.close()
                    except Exception as exc:
                        extra_notes.append(f"Probe error ({probe_url}): {exc}")
            findings.append(Finding(
                check_id="STA-CLOUD-FIREBASE",
                title="Firebase Realtime Database Reference Detected",
                category="Backend API and Server-side Testing",
                tab_index=11,
                severity=sev,
                status=status,
                automation_level=AutomationLevel.ASSISTED,
                cwe_id="CWE-284",
                description="Firebase Realtime Database URL found; verify security rules enforce authentication rather than public read/write (/.json).",
                evidence="URLs:\n" + "\n".join(sorted(firebase_dbs)[:10]) + ("\nVerification:\n" + "\n".join(extra_notes) if extra_notes else ""),
                remediation="Enforce strict Firebase Realtime Database security rules (auth != null and user ownership checks).",
            ))

        if firebase_buckets or remote_config_detected:
            findings.append(Finding(
                check_id="STA-CLOUD-FIREBASE",
                title="Firebase Storage Bucket / Remote Config Exposure Review",
                category="Backend API and Server-side Testing",
                tab_index=11,
                severity=Severity.LOW,
                status=CheckStatus.NEEDS_REVIEW,
                automation_level=AutomationLevel.ASSISTED,
                description="Firebase Storage bucket references or Remote Config APIs detected; verify IAM/rules and ensure Remote Config holds no secrets.",
                evidence=f"Buckets: {sorted(firebase_buckets)[:10]} | RemoteConfig={remote_config_detected}",
                remediation="Restrict Firebase Storage rules and avoid storing sensitive keys in Remote Config.",
            ))

        return findings
