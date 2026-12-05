"""JSON, SARIF, and CSV exporters plus stable finding-baseline comparison and redaction."""
import csv
import io
import json
from pathlib import Path
from typing import Iterable, Optional

from core.security import redact_findings


def _key(item):
    return "|".join((item.check_id, item.affected_component or "", item.source_file or ""))


def _row(item):
    data = item.model_dump(mode="json")
    data["fingerprint"] = _key(item)
    return data


def compare_baseline(findings, baseline_path):
    try:
        previous = json.loads(Path(baseline_path).read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError) as exc:
        raise ValueError("Could not read baseline JSON: " + str(exc))
    rows = previous.get("findings", previous) if isinstance(previous, dict) else previous
    if not isinstance(rows, list):
        raise ValueError("Baseline JSON must contain a findings array")
    old = {
        row.get("fingerprint") or "|".join((row.get("check_id", ""),
              row.get("affected_component") or "", row.get("source_file") or "")): row
        for row in rows if isinstance(row, dict)
    }
    now = {_key(item): item for item in findings}
    states = {}
    for key, item in now.items():
        prior = old.get(key)
        if not prior:
            states[key] = "New"
        elif prior.get("status") != item.status.value or prior.get("severity") != item.severity.value:
            states[key] = "Regressed" if item.status.value in ("Fail", "Needs Review") else "Fixed"
        else:
            states[key] = "Unchanged"
    fixed = sorted(set(old) - set(now))
    return states, fixed


def export_findings(
    findings: Iterable,
    output_path: str,
    output_format: str = "json",
    baseline_path: Optional[str] = None,
    redact: bool = False,
):
    findings_list = list(redact_findings(findings) if redact else findings)
    rows = [_row(item) for item in findings_list]
    states, fixed = compare_baseline(findings_list, baseline_path) if baseline_path else ({}, [])
    for row in rows:
        if states:
            row["change"] = states.get(row["fingerprint"], "Unchanged")

    if output_format == "json":
        payload = {"schema_version": 1, "findings": rows, "fixed_fingerprints": fixed}
        Path(output_path).write_text(json.dumps(payload, indent=2, ensure_ascii=False) + "\n", encoding="utf-8")
    elif output_format == "sarif":
        payload = {
            "version": "2.1.0",
            "$schema": "https://json.schemastore.org/sarif-2.1.0.json",
            "runs": [{
                "tool": {
                    "driver": {
                        "name": "TIR",
                        "rules": [{"id": item.check_id, "shortDescription": {"text": item.title}} for item in findings_list],
                    }
                },
                "results": [{
                    "ruleId": item.check_id,
                    "level": "error" if item.severity.value in ("Critical", "High") else "warning",
                    "message": {"text": item.description},
                    "locations": ([{"physicalLocation": {"artifactLocation": {"uri": item.source_file}}}] if item.source_file else []),
                    "properties": {
                        "status": item.status.value,
                        "validation_status": getattr(item.validation_status, "value", str(item.validation_status)),
                        "automation_level": getattr(item.automation_level, "value", str(item.automation_level)),
                        "verification_status": item.verification_status.value,
                        "confidence_score": item.confidence_score,
                        "maswe": item.maswe_refs,
                        "mastg": item.mastg_refs,
                        "regulatory_refs": item.regulatory_refs,
                        "fingerprint": _key(item),
                        "change": states.get(_key(item), "Unchanged"),
                    },
                } for item in findings_list],
            }],
        }
        Path(output_path).write_text(json.dumps(payload, indent=2, ensure_ascii=False) + "\n", encoding="utf-8")
    elif output_format == "csv":
        out_path = Path(output_path)
        with out_path.open("w", encoding="utf-8", newline="") as handle:
            writer = csv.writer(handle)
            writer.writerow([
                "check_id", "title", "category", "tab_index", "severity", "status",
                "validation_status", "automation_level", "analysis_type", "verification_status",
                "affected_component", "source_file", "class_name", "method_name",
                "cwe_id", "masvs_ref", "change", "evidence", "remediation",
            ])
            for item in findings_list:
                fp = _key(item)
                writer.writerow([
                    item.check_id,
                    item.title,
                    item.category,
                    item.tab_index,
                    item.severity.value,
                    item.status.value,
                    getattr(item.validation_status, "value", str(item.validation_status)),
                    getattr(item.automation_level, "value", str(item.automation_level)),
                    item.analysis_type.value,
                    item.verification_status.value,
                    item.affected_component or "",
                    item.source_file or "",
                    item.class_name or "",
                    item.method_name or "",
                    item.cwe_id or "",
                    item.masvs_ref or "",
                    states.get(fp, "Unchanged") if states else "",
                    (item.evidence or "").replace("\r", " ").replace("\n", " | ")[:500],
                    item.remediation or "",
                ])
    else:
        raise ValueError("Unsupported report format: " + output_format)
