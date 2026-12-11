"""First-party vs. third-party SDK attribution, priority ranking, and CVSS 4.0 enrichment."""
from typing import Iterable, List, Optional
from core.cvss import compute_cvss4
from core.models import CheckStatus, Finding, Severity


_KNOWN_THIRD_PARTY_PREFIXES = (
    "com.google.",
    "androidx.",
    "android.support.",
    "com.android.",
    "com.facebook.",
    "okhttp3.",
    "com.squareup.",
    "retrofit2.",
    "io.reactivex.",
    "io.sentry.",
    "com.appsflyer.",
    "com.mixpanel.",
    "com.bumptech.",
    "org.apache.",
    "kotlin.",
    "kotlinx.",
    "com.fasterxml.",
    "org.bouncycastle.",
    "io.netty.",
)

_SEV_WEIGHT = {
    Severity.CRITICAL: 0,
    Severity.HIGH: 1,
    Severity.MEDIUM: 2,
    Severity.LOW: 3,
    Severity.INFO: 4,
}


def classify_attribution(finding: Finding, app_package: Optional[str]) -> str:
    """Classify finding location as first_party, third_party_sdk, or unknown."""
    target = " ".join(filter(None, [finding.class_name, finding.affected_component, finding.evidence])).lower()
    if app_package:
        pkg_prefix = ".".join(app_package.lower().split(".")[:2])
        if app_package.lower() in target or (pkg_prefix and pkg_prefix in target and not any(p in target for p in _KNOWN_THIRD_PARTY_PREFIXES)):
            return "first_party"
    if any(prefix in target for prefix in _KNOWN_THIRD_PARTY_PREFIXES):
        return "third_party_sdk"
    if finding.source_file in ("AndroidManifest.xml", "res/xml/network_security_config.xml"):
        return "first_party"
    return "unknown"


def enrich_attribution_and_cvss(findings: Iterable[Finding], app_package: Optional[str]) -> List[Finding]:
    """Attach attribution, priority_rank, canonical_rule_id, and CVSS 4.0 scores, sorting first-party issues first."""
    enriched: List[Finding] = []
    for item in findings:
        attr = classify_attribution(item, app_package)
        priority = 1 if attr == "first_party" else 2 if attr == "unknown" else 3
        updated = item.model_copy(update={
            "attribution": attr,
            "priority_rank": priority,
            "canonical_rule_id": item.canonical_rule_id or item.check_id,
        })
        vec, score = compute_cvss4(updated)
        enriched.append(updated.model_copy(update={
            "cvss4_vector": vec,
            "cvss4_score": score,
        }))

    enriched.sort(key=lambda f: (
        0 if f.status == CheckStatus.FAIL else 1 if f.status == CheckStatus.NEEDS_REVIEW else 2,
        f.priority_rank,
        _SEV_WEIGHT.get(f.severity, 9),
        f.tab_index,
        f.check_id,
    ))
    return enriched
