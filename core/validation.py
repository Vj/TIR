"""Vulnerability validation lifecycle and conservative evidence classification."""
from typing import Iterable, List, Optional
from core.models import (
    AnalysisType,
    AutomationLevel,
    CheckStatus,
    Finding,
    ValidationStatus,
    VerificationStatus,
)


def classify_finding_lifecycle(finding: Finding) -> Finding:
    """Assign conservative automation_level and validation_status without auto-confirming static matches."""
    validation_status = finding.validation_status
    automation_level = finding.automation_level

    # Static pattern matches must not automatically claim Confirmed exploitable vulnerability.
    if finding.analysis_type == AnalysisType.STATIC:
        if finding.status == CheckStatus.NEEDS_REVIEW:
            validation_status = ValidationStatus.NEEDS_VALIDATION
            if automation_level == AutomationLevel.AUTOMATED:
                automation_level = AutomationLevel.ASSISTED
        elif finding.status == CheckStatus.FAIL:
            # Keep as Detected (not Confirmed) until dynamic or analyst validation occurs.
            if validation_status == ValidationStatus.CONFIRMED and finding.verification_status == VerificationStatus.STATIC_ONLY:
                validation_status = ValidationStatus.DETECTED
        elif finding.status == CheckStatus.NOT_APPLICABLE:
            validation_status = ValidationStatus.NOT_APPLICABLE

    elif finding.analysis_type in (AnalysisType.DYNAMIC, AnalysisType.HYBRID):
        if finding.status == CheckStatus.FAIL and finding.verification_status == VerificationStatus.DYNAMICALLY_CONFIRMED:
            if validation_status == ValidationStatus.DETECTED:
                validation_status = ValidationStatus.CONFIRMED
        elif finding.status == CheckStatus.NEEDS_REVIEW:
            validation_status = ValidationStatus.NEEDS_VALIDATION
            if automation_level == AutomationLevel.AUTOMATED:
                automation_level = AutomationLevel.ASSISTED

    return finding.model_copy(update={
        "automation_level": automation_level,
        "validation_status": validation_status,
    })


def classify_findings_lifecycle(findings: Iterable[Finding]) -> List[Finding]:
    return [classify_finding_lifecycle(item) for item in findings]


def update_finding_validation(
    findings: List[Finding],
    check_id: str,
    new_status: ValidationStatus,
    analyst_note: Optional[str] = None,
    affected_component: Optional[str] = None,
) -> tuple[List[Finding], int]:
    """Update validation_status on matching findings and record optional analyst note."""
    updated: List[Finding] = []
    count = 0
    for item in findings:
        matches_id = item.check_id == check_id
        matches_comp = affected_component is None or item.affected_component == affected_component
        if matches_id and matches_comp:
            meta = dict(item.metadata)
            if analyst_note:
                notes = list(meta.get("analyst_validation_notes", []))
                notes.append(analyst_note)
                meta["analyst_validation_notes"] = notes
            meta["manual_validation_status"] = new_status.value
            updated.append(item.model_copy(update={
                "validation_status": new_status,
                "metadata": meta,
            }))
            count += 1
        else:
            updated.append(item)
    return updated, count
