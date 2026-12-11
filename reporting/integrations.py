"""Third-party security workflow exporters & importers (DefectDojo, Jira, MobSF, Burp)."""
import json
from pathlib import Path
from typing import Any, Dict, List
import xml.etree.ElementTree as ET

from core.models import AuditSession, CheckStatus, Finding, Severity
from core.security import safe_parse_xml


def export_defectdojo_json(session: AuditSession, output_path: str) -> Path:
    """Export findings in DefectDojo Generic Findings Import JSON schema."""
    payload = {
        "findings": [
            {
                "title": f"[{f.check_id}] {f.title}",
                "date": session.timestamp[:10],
                "severity": f.severity.value if f.severity != Severity.INFO else "Info",
                "description": f.description,
                "mitigation": f.remediation or "Review according to OWASP MASVS.",
                "impact": f"Attribution: {f.attribution} | Validation: {f.validation_status.value}",
                "cwe": int(f.cwe_id.split("-")[1]) if f.cwe_id and "-" in f.cwe_id and f.cwe_id.split("-")[1].isdigit() else 0,
                "cvssv3_score": f.cvss4_score,
                "file_path": f.source_file or "",
                "component_name": f.affected_component or "",
                "active": f.status in (CheckStatus.FAIL, CheckStatus.NEEDS_REVIEW),
                "verified": f.validation_status.value == "Confirmed",
                "false_p": f.validation_status.value == "False Positive",
                "unique_id_from_tool": f"{f.check_id}:{f.affected_component or f.source_file or f.title}",
                "tags": [f.category, f.attribution, *(f.mastg_refs[:3])],
            }
            for f in session.findings
        ]
    }
    out = Path(output_path).resolve()
    out.parent.mkdir(parents=True, exist_ok=True)
    out.write_text(json.dumps(payload, indent=2) + "\n", encoding="utf-8")
    return out


def export_jira_issues_json(session: AuditSession, output_path: str, project_key: str = "SEC") -> Path:
    """Export actionable findings in Jira REST bulk-create issue payload format."""
    issues = []
    for f in session.findings:
        if f.status not in (CheckStatus.FAIL, CheckStatus.NEEDS_REVIEW):
            continue
        issues.append({
            "fields": {
                "project": {"key": project_key},
                "summary": f"[TIR][{f.severity.value}] {f.check_id}: {f.title}",
                "issuetype": {"name": "Bug"},
                "priority": {"name": "Highest" if f.severity in (Severity.CRITICAL, Severity.HIGH) else "Medium"},
                "labels": ["tir", "android-security", f.attribution, *(f.mastg_refs[:2])],
                "description": (
                    f"Package: {session.package_name} ({session.version_name})\n"
                    f"Component: {f.affected_component or 'N/A'}\n"
                    f"File: {f.source_file or 'N/A'}\n"
                    f"CVSS 4.0: {f.cvss4_score} ({f.cvss4_vector or 'N/A'})\n\n"
                    f"Description:\n{f.description}\n\n"
                    f"Evidence:\n{(f.evidence or '')[:1000]}\n\n"
                    f"Remediation:\n{f.remediation or 'N/A'}\n"
                    f"Retest: {f.retest_procedure or 'Re-run TIR scan after fix.'}"
                ),
            }
        })
    out = Path(output_path).resolve()
    out.parent.mkdir(parents=True, exist_ok=True)
    out.write_text(json.dumps({"issueUpdates": issues}, indent=2) + "\n", encoding="utf-8")
    return out


def export_mobsf_summary(session: AuditSession, output_path: str) -> Path:
    """Export MobSF-compatible JSON summary structure for interoperability."""
    high = [f for f in session.findings if f.severity in (Severity.CRITICAL, Severity.HIGH)]
    warn = [f for f in session.findings if f.severity == Severity.MEDIUM]
    info = [f for f in session.findings if f.severity in (Severity.LOW, Severity.INFO)]
    payload = {
        "app_name": session.app_name or session.package_name,
        "package_name": session.package_name,
        "version_name": session.version_name,
        "version_code": session.version_code,
        "sha256": session.sha256,
        "min_sdk": session.min_sdk,
        "target_sdk": session.target_sdk,
        "permissions": {p.get("name", "unknown"): p for p in session.permissions if isinstance(p, dict)},
        "high": [{"title": f.title, "description": f.description, "section": f.category} for f in high],
        "warning": [{"title": f.title, "description": f.description, "section": f.category} for f in warn],
        "info": [{"title": f.title, "description": f.description, "section": f.category} for f in info],
    }
    out = Path(output_path).resolve()
    out.parent.mkdir(parents=True, exist_ok=True)
    out.write_text(json.dumps(payload, indent=2) + "\n", encoding="utf-8")
    return out


def import_burp_xml_endpoints(burp_xml_path: str) -> List[Dict[str, str]]:
    """Safely parse Burp Suite XML item exports (XXE-protected) into endpoint records for api-test/OpenAPI."""
    raw = Path(burp_xml_path).read_text(encoding="utf-8", errors="replace")
    root = safe_parse_xml(raw)
    endpoints: List[Dict[str, str]] = []
    seen: set[tuple] = set()
    for item in root.findall(".//item"):
        scheme = (item.findtext("protocol") or "https").lower()
        host = (item.findtext("host") or "").lower()
        path = (item.findtext("path") or "/").split("?")[0]
        method = (item.findtext("method") or "GET").upper()
        if host and (scheme, host, path, method) not in seen:
            seen.add((scheme, host, path, method))
            endpoints.append({
                "scheme": scheme,
                "host": host,
                "path": path,
                "method": method,
                "source": "burp_xml",
            })
    return endpoints
