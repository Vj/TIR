from enum import Enum
from typing import List, Optional, Any, Dict
from pydantic import BaseModel, Field

class Severity(str, Enum):
    INFO = "Informational"
    LOW = "Low"
    MEDIUM = "Medium"
    HIGH = "High"
    CRITICAL = "Critical"

class CheckStatus(str, Enum):
    PASS = "Pass"
    FAIL = "Fail"
    NEEDS_REVIEW = "Needs Review"
    NOT_APPLICABLE = "N/A"
    PENDING = "Pending"

class AnalysisType(str, Enum):
    STATIC = "Static Analysis"
    DYNAMIC = "Dynamic Runtime" 
    HYBRID = "Hybrid Verified"

class VerificationStatus(str, Enum):
    STATIC_ONLY = "STATIC_ONLY"
    DYNAMICALLY_CONFIRMED = "DYNAMICALLY_CONFIRMED"
    NOT_OBSERVED = "NOT_OBSERVED"
    UNREACHABLE_AT_RUNTIME = "UNREACHABLE_AT_RUNTIME"
    UNVERIFIED = "UNVERIFIED"


class Confidence(str, Enum):
    LOW = "Low"
    MEDIUM = "Medium"
    HIGH = "High"


class AutomationLevel(str, Enum):
    AUTOMATED = "Automated"
    ASSISTED = "Assisted"
    MANUAL = "Manual"


class ValidationStatus(str, Enum):
    DETECTED = "Detected"
    NEEDS_VALIDATION = "Needs Validation"
    CONFIRMED = "Confirmed"
    FALSE_POSITIVE = "False Positive"
    NOT_REPRODUCIBLE = "Not Reproducible"
    NOT_APPLICABLE = "Not Applicable"
    REMEDIATED = "Remediated"
    RETEST_REQUIRED = "Retest Required"


class Finding(BaseModel):
    check_id: str
    title: str
    category: str
    tab_index: int
    severity: Severity
    status: CheckStatus
    description: str
    evidence: Optional[str] = None
    remediation: Optional[str] = None
    metadata: Dict[str, Any] = Field(default_factory=dict)
    # Enhanced Component, CWE, and Standard References
    affected_component: Optional[str] = None
    source_file: Optional[str] = None
    class_name: Optional[str] = None
    method_name: Optional[str] = None
    line_number: Optional[int] = None
    cwe_id: Optional[str] = None
    masvs_ref: Optional[str] = None
    mastg_ref: Optional[str] = None
    analysis_type: AnalysisType = AnalysisType.STATIC
    automation_level: AutomationLevel = AutomationLevel.AUTOMATED
    validation_status: ValidationStatus = ValidationStatus.DETECTED
    maswe_refs: List[str] = Field(default_factory=list)
    mastg_refs: List[str] = Field(default_factory=list)
    regulatory_refs: List[str] = Field(default_factory=list)
    regulatory_catalog_version: Optional[str] = None
    verification_status: VerificationStatus = VerificationStatus.STATIC_ONLY
    confidence: Confidence = Confidence.MEDIUM
    confidence_score: float = Field(default=0.5, ge=0.0, le=1.0)
    coverage: Dict[str, Any] = Field(default_factory=dict)
    correlation_key: Optional[str] = None
    rule_catalog_version: str = "owasp-mastg-v2.0.0"
    poc_preconditions: Optional[str] = None
    poc_command: Optional[str] = None
    poc_expected: Optional[str] = None
    poc_observed: Optional[str] = None
    remediation_example: Optional[str] = None
    retest_procedure: Optional[str] = None
    attribution: str = "unknown"  # first_party | third_party_sdk | unknown
    priority_rank: int = 2
    cvss4_vector: Optional[str] = None
    cvss4_score: Optional[float] = None
    evidence_hash: Optional[str] = None
    canonical_rule_id: Optional[str] = None
    
    # Reproduction / Evidence artifacts
    reproduction_sequence: Optional[List[str]] = None
    evidence_image: Optional[str] = None
    evidence_log: Optional[str] = None

    
class AuditSession(BaseModel):
    session_id: str
    target_apk: str
    app_name: Optional[str] = None
    package_name: Optional[str] = None
    version_name: Optional[str] = None
    timestamp: str
    findings: List[Finding] = Field(default_factory=list)
    ai_analysis: Optional[str] = None  # Holds Ollama's synthesized assessment
    file_size: Optional[str] = None
    sha256: Optional[str] = None
    sha512: Optional[str] = None
    min_sdk: Optional[str] = "N/A"
    target_sdk: Optional[str] = "N/A"
    version_code: Optional[str] = "1"
    cert_status: Optional[str] = "Unverified"
    cert_fingerprint: Optional[str] = "N/A"
    cert_subject: Optional[str] = "N/A"
    cert_issuer: Optional[str] = "N/A"
    cert_valid_from: Optional[str] = "N/A"
    cert_valid_to: Optional[str] = "N/A"
    signing_schemes: List[str] = Field(default_factory=list)
    debuggable: Optional[bool] = None
    package_type: str = "APK"
    split_apks: List[str] = Field(default_factory=list)
    exported_components: Dict[str, List[str]] = Field(default_factory=dict)
    deep_links: List[Dict[str, Any]] = Field(default_factory=list)
    native_libraries: List[str] = Field(default_factory=list)
    embedded_sdks: List[str] = Field(default_factory=list)
    network_security_configs: List[str] = Field(default_factory=list)
    permissions: List[Dict[str, Any]] = Field(default_factory=list)
    completion_status: str = "completed"
    assessment_profile: str = "standard"
    report_version: str = "1.0.0"
    tool_version: str = "TIR Auditor v1.0.0"
    rule_catalog_version: str = "owasp-mastg-v2.0.0"
    command_line: Optional[str] = None
    device_fingerprint: Optional[str] = None
    frida_version: Optional[str] = None
    framework_detected: Optional[str] = None
    static_confidence: str = "High"
    evidence_chain_root: Optional[str] = None
    coverage_summary: Dict[str, Any] = Field(default_factory=dict)
    device_compatibility: Dict[str, Any] = Field(default_factory=dict)

