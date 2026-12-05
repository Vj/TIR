"""Standalone report rendering engine for HTML, PDF, JSON, SARIF, and CSV deliverables."""
import datetime
import os
from pathlib import Path
from typing import Optional
from jinja2 import Environment, FileSystemLoader, select_autoescape

from core.models import AuditSession, CheckStatus, Severity
from core.regulatory import build_regulatory_summary, load_regulatory_catalog
from core.security import redact_findings
from core.test_cases import compute_workspace_coverage_matrix
from reporting.exporters import compare_baseline, export_findings


class ReportGenerator:
    """Render AuditSession reports across HTML, PDF, JSON, SARIF, and CSV."""

    def __init__(self, template_dir: Optional[str] = None):
        if template_dir is None:
            template_dir = str(Path(__file__).resolve().parent / "templates")
        self.env = Environment(
            loader=FileSystemLoader(template_dir),
            autoescape=select_autoescape(["html", "xml"]),
        )

    def render_html(
        self,
        session: AuditSession,
        redact: bool = False,
        baseline_path: Optional[str] = None,
        history_entries: Optional[list] = None,
    ) -> str:
        findings = list(redact_findings(session.findings) if redact else session.findings)
        render_session = session.model_copy(update={"findings": findings})
        counts = {
            "Total": len(findings), "Fail": 0, "Needs_Review": 0, "Pass": 0,
            "Critical": 0, "High": 0, "Medium": 0, "Low": 0, "Informational": 0,
        }
        for f in findings:
            if f.status == CheckStatus.FAIL:
                counts["Fail"] += 1
                counts[f.severity.value] = counts.get(f.severity.value, 0) + 1
            elif f.status == CheckStatus.NEEDS_REVIEW:
                counts["Needs_Review"] += 1
                counts[f.severity.value] = counts.get(f.severity.value, 0) + 1
            elif f.status == CheckStatus.PASS:
                counts["Pass"] += 1

        baseline_summary = None
        if baseline_path:
            states, fixed = compare_baseline(findings, baseline_path)
            baseline_summary = {
                "new": sum(1 for v in states.values() if v == "New"),
                "regressed": sum(1 for v in states.values() if v == "Regressed"),
                "fixed": len(fixed) + sum(1 for v in states.values() if v == "Fixed"),
                "unchanged": sum(1 for v in states.values() if v == "Unchanged"),
            }

        coverage_matrix = compute_workspace_coverage_matrix(findings)
        roadmap = {
            "immediate": [f for f in findings if f.severity in (Severity.CRITICAL, Severity.HIGH) and f.status in (CheckStatus.FAIL, CheckStatus.NEEDS_REVIEW)],
            "short_term": [f for f in findings if f.status == CheckStatus.FAIL and f.severity == Severity.MEDIUM],
            "scheduled": [f for f in findings if (f.status == CheckStatus.NEEDS_REVIEW or f.severity == Severity.LOW) and not (f.status == CheckStatus.NEEDS_REVIEW and f.severity in (Severity.CRITICAL, Severity.HIGH))],
        }
        template = self.env.get_template("report_base.html")
        return template.render(
            session=render_session,
            counts=counts,
            roadmap=roadmap,
            coverage_matrix=coverage_matrix,
            baseline_summary=baseline_summary,
            history_entries=history_entries or [],
            regulatory_summary=build_regulatory_summary(findings),
            regulatory_disclaimer=load_regulatory_catalog().get("disclaimer"),
            tool_version=render_session.tool_version,
            date=datetime.datetime.now().strftime("%Y-%m-%d %H:%M:%S"),
        )

    def export(
        self,
        session: AuditSession,
        output_path: str,
        output_format: str = "html",
        baseline_path: Optional[str] = None,
        redact: bool = False,
        history_entries: Optional[list] = None,
    ) -> str:
        output_path = os.path.abspath(output_path)
        os.makedirs(os.path.dirname(output_path) or ".", exist_ok=True)
        fmt = output_format.lower()
        if fmt in ("json", "sarif", "csv"):
            export_findings(session.findings, output_path, fmt, baseline_path=baseline_path, redact=redact)
            return output_path

        html_out = self.render_html(
            session,
            redact=redact,
            baseline_path=baseline_path,
            history_entries=history_entries,
        )
        if fmt == "html" or output_path.lower().endswith(".html"):
            Path(output_path).write_text(html_out, encoding="utf-8")
            return output_path

        try:
            from weasyprint import HTML
            HTML(string=html_out).write_pdf(output_path)
            return output_path
        except (ImportError, OSError):
            fallback = os.path.splitext(output_path)[0] + ".html"
            Path(fallback).write_text(html_out, encoding="utf-8")
            return fallback
