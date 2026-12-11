"""Deterministic CVSS v4.0 vector & score helper adjusted by reachability and verification state."""
from typing import Tuple
from core.models import Finding, Severity, VerificationStatus


def compute_cvss4(finding: Finding) -> Tuple[str, float]:
    """Derive a transparent CVSS:4.0 vector and numeric score from severity, exposure, and reachability."""
    sev = finding.severity
    base_map = {
        Severity.CRITICAL: ("AV:N/AC:L/AT:N/PR:N/UI:N/VC:H/VI:H/VA:H/SC:N/SI:N/SA:N", 9.3),
        Severity.HIGH: ("AV:N/AC:L/AT:P/PR:N/UI:N/VC:H/VI:L/VA:N/SC:N/SI:N/SA:N", 7.8),
        Severity.MEDIUM: ("AV:L/AC:L/AT:P/PR:L/UI:N/VC:L/VI:L/VA:N/SC:N/SI:N/SA:N", 5.1),
        Severity.LOW: ("AV:L/AC:H/AT:P/PR:L/UI:P/VC:L/VI:N/VA:N/SC:N/SI:N/SA:N", 2.4),
        Severity.INFO: ("AV:L/AC:H/AT:P/PR:H/UI:A/VC:N/VI:N/VA:N/SC:N/SI:N/SA:N", 0.0),
    }
    vector, score = base_map.get(sev, base_map[Severity.INFO])

    # Adjust score conservatively by verification and third-party/reachability context
    if score > 0.0:
        if finding.verification_status == VerificationStatus.DYNAMICALLY_CONFIRMED:
            score = min(10.0, round(score + 0.4, 1))
        elif finding.attribution == "third_party_sdk" and finding.metadata.get("reachability") != "reachable_from_exported_entrypoint":
            score = max(1.0, round(score - 0.8, 1))
    return f"CVSS:4.0/{vector}", score
