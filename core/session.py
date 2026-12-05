"""Audit session persistence, assessment history, and validation state storage."""
import json
from pathlib import Path
from typing import List, Optional
from core.models import AuditSession


def save_session(session: AuditSession, output_path: str) -> Path:
    """Persist an AuditSession to disk as formatted JSON."""
    path = Path(output_path).resolve()
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(session.model_dump_json(indent=2) + "\n", encoding="utf-8")
    return path


def load_session(session_path: str) -> AuditSession:
    """Load an AuditSession from a saved JSON file."""
    path = Path(session_path).resolve()
    data = json.loads(path.read_text(encoding="utf-8"))
    return AuditSession.model_validate(data)


def append_assessment_history(history_path: str, session: AuditSession) -> List[dict]:
    """Append a compact summary entry to an assessment history JSON log."""
    path = Path(history_path).resolve()
    path.parent.mkdir(parents=True, exist_ok=True)
    entries: List[dict] = []
    if path.is_file():
        try:
            loaded = json.loads(path.read_text(encoding="utf-8"))
            if isinstance(loaded, list):
                entries = loaded
        except (OSError, json.JSONDecodeError):
            entries = []
    entries.append({
        "session_id": session.session_id,
        "report_version": session.report_version,
        "timestamp": session.timestamp,
        "package_name": session.package_name,
        "version_name": session.version_name,
        "sha256": session.sha256,
        "completion_status": session.completion_status,
        "total_findings": len(session.findings),
        "fail_count": sum(1 for f in session.findings if f.status.value == "Fail"),
    })
    path.write_text(json.dumps(entries, indent=2) + "\n", encoding="utf-8")
    return entries
