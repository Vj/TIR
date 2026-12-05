"""Structured Business Logic Security Testing Templates and Workflow Evaluator (Section 12)."""
import json
from pathlib import Path
from typing import Any, Dict, List

from core.logic_evaluator import BusinessLogicRecorder
from core.models import AutomationLevel, Finding, Severity


BUSINESS_LOGIC_TEMPLATES: List[Dict[str, Any]] = [
    {"check_id": "BL-01", "title": "Price Manipulation", "severity": "High", "objective": "Modify unit price or currency fields in checkout requests using an approved test account.", "remediation": "Compute all pricing server-side from authoritative catalog records."},
    {"check_id": "BL-02", "title": "Quantity Manipulation", "severity": "High", "objective": "Submit negative, zero, or fractional quantities in cart/order APIs.", "remediation": "Validate integer quantity bounds (> 0) server-side."},
    {"check_id": "BL-03", "title": "Coupon and Discount Abuse", "severity": "Medium", "objective": "Reuse single-use promo codes or stack mutually exclusive discounts.", "remediation": "Enforce atomic coupon redemption locks and stacking rules server-side."},
    {"check_id": "BL-04", "title": "Payment Workflow Bypass", "severity": "Critical", "objective": "Skip payment confirmation step and invoke order-completion endpoint directly.", "remediation": "Verify cryptographic payment gateway settlement server-side before order fulfillment."},
    {"check_id": "BL-05", "title": "Transaction Replay", "severity": "High", "objective": "Replay signed or captured non-production transaction confirmation payloads.", "remediation": "Bind transactions to single-use server nonces/idempotency keys."},
    {"check_id": "BL-06", "title": "Duplicate Transaction Processing", "severity": "High", "objective": "Send concurrent identical transfer/checkout requests to test race conditions.", "remediation": "Use database transactional locks and idempotency keys."},
    {"check_id": "BL-07", "title": "Account Ownership Validation", "severity": "High", "objective": "Attempt profile/wallet mutation referencing test Account A identifier from test Account B.", "remediation": "Derive acting user identity from verified server session, not client-supplied IDs."},
    {"check_id": "BL-08", "title": "IDOR / BOLA in Business Workflows", "severity": "High", "objective": "Access another test account's invoice, order, or document ID.", "remediation": "Enforce per-object ownership checks on every workflow endpoint."},
    {"check_id": "BL-09", "title": "Unauthorized Function Access", "severity": "High", "objective": "Invoke maker-checker/admin workflow actions from standard test user session.", "remediation": "Enforce RBAC/function-level authorization server-side."},
    {"check_id": "BL-10", "title": "Workflow Step Bypass", "severity": "High", "objective": "Jump directly to final step (e.g., KYC/OTP verified state) without completing prior steps.", "remediation": "Enforce server-side state machine transitions."},
    {"check_id": "BL-11", "title": "File Upload Restrictions", "severity": "Medium", "objective": "Upload disallowed MIME/extensions or oversized files in KYC/attachment flows.", "remediation": "Validate magic bytes, enforce strict extension allow-lists, size caps, and isolated storage."},
    {"check_id": "BL-12", "title": "Approval Workflow Bypass", "severity": "High", "objective": "Self-approve a request created by the same test user in dual-control workflows.", "remediation": "Enforce maker != checker identity validation server-side."},
    {"check_id": "BL-13", "title": "Rate-Limit Weaknesses in Sensitive Flows", "severity": "Medium", "objective": "Test OTP/PIN/coupon endpoints with bounded test bursts for lockout enforcement.", "remediation": "Apply progressive backoff, lockout, and per-account rate limits."},
    {"check_id": "BL-14", "title": "Multi-Account Workflow Testing", "severity": "Medium", "objective": "Verify session isolation and cross-account state leakage when switching test accounts.", "remediation": "Purge all local caches, tokens, and session state upon logout/account switch."},
    {"check_id": "BL-15", "title": "Insecure Transaction State Handling", "severity": "High", "objective": "Tamper with client-supplied transaction status fields (e.g., status=APPROVED).", "remediation": "Keep authoritative transaction state exclusively on the server."},
]


class BusinessLogicEngine:
    """Generate structured test templates and record expected vs. actual outcomes into Tab 10 Findings."""

    @staticmethod
    def generate_workflow_template(output_path: Optional[str] = None) -> Dict[str, Any]:
        template = {
            "schema_version": 1,
            "workspace": "Tab 10: Business Logic Testing",
            "safety_notice": "Execute strictly against approved non-production test accounts and test objects.",
            "cases": [
                {
                    **item,
                    "tested": False,
                    "is_vulnerable": False,
                    "endpoint": "",
                    "test_account": "",
                    "test_payload": "",
                    "expected_behavior": "Server rejects manipulated request with 4xx and preserves invariant.",
                    "observed_response": "",
                }
                for item in BUSINESS_LOGIC_TEMPLATES
            ],
        }
        if output_path:
            out = Path(output_path).resolve()
            out.parent.mkdir(parents=True, exist_ok=True)
            out.write_text(json.dumps(template, indent=2) + "\n", encoding="utf-8")
        return template

    @staticmethod
    def evaluate_workflow_results(workflow_path: str) -> List[Finding]:
        data = json.loads(Path(workflow_path).read_text(encoding="utf-8"))
        findings: List[Finding] = []
        for case in data.get("cases", []):
            sev_str = str(case.get("severity", "Medium")).upper()
            severity = Severity[sev_str] if sev_str in Severity.__members__ else Severity.MEDIUM
            finding = BusinessLogicRecorder.create_logic_finding(
                check_id=case["check_id"],
                title=case["title"],
                tested=bool(case.get("tested")),
                is_vulnerable=bool(case.get("is_vulnerable")),
                severity=severity,
                endpoint=str(case.get("endpoint", "")),
                test_payload=str(case.get("test_payload", "")),
                observed_response=str(case.get("observed_response", "")),
                remediation=str(case.get("remediation", "")),
            )
            findings.append(finding.model_copy(update={
                "automation_level": AutomationLevel.MANUAL,
                "poc_expected": case.get("expected_behavior"),
                "poc_observed": case.get("observed_response") or None,
            }))
        return findings
