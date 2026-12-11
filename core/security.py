"""Security controls for TIR itself: path validation, input sanitization, archive/XML hardening, redaction, and hash-chaining."""
import hashlib
import os
import re
import subprocess
import zipfile
import xml.etree.ElementTree as ET
from pathlib import Path
from typing import Iterable, List, Optional, Sequence, Tuple


PACKAGE_PATTERN = re.compile(r"^[A-Za-z0-9_]+(?:\.[A-Za-z0-9_]+)+$")
DEVICE_SERIAL_PATTERN = re.compile(r"^[A-Za-z0-9._:-]{1,128}$")
COMPONENT_PATTERN = re.compile(r"^[A-Za-z0-9_.$]{1,256}$")

_SENSITIVE_PATTERNS: List[tuple] = [
    (re.compile(r"(?i)(Authorization\s*:\s*Bearer\s+)[A-Za-z0-9._\-+/=]{8,}"), r"\1[REDACTED]"),
    (re.compile(r"(?i)\b(Bearer\s+)[A-Za-z0-9._\-+/=]{12,}"), r"\1[REDACTED]"),
    (re.compile(r"(?i)((?:password|passwd|pwd|secret|api[_-]?key|access[_-]?token|refresh[_-]?token|client[_-]?secret|private[_-]?key)\s*[:=]\s*['\"]?)([^'\"\s,;}{]{4,})"), r"\1[REDACTED]"),
    (re.compile(r"([?&](?:token|access_token|auth|api_key|apikey|secret|password|session)=)([^&\s]+)", re.IGNORECASE), r"\1[REDACTED]"),
    (re.compile(r"\beyJ[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{4,}\b"), "[REDACTED_JWT]"),
    (re.compile(r"AKIA[0-9A-Z]{16}"), "AKIA[REDACTED]"),
    (re.compile(r"AIza[0-9A-Za-z_-]{35}"), "AIza[REDACTED]"),
    (re.compile(r"-----BEGIN (?:RSA |EC |DSA |OPENSSH )?PRIVATE KEY-----[\s\S]*?-----END [^-]+-----"), "[REDACTED_PRIVATE_KEY]"),
]


def validate_package_name(package_name: str) -> str:
    """Validate an Android application package identifier."""
    if not isinstance(package_name, str) or not PACKAGE_PATTERN.fullmatch(package_name.strip()):
        raise ValueError(f"Invalid Android package identifier: {package_name!r}")
    return package_name.strip()


def validate_device_serial(device_id: Optional[str]) -> Optional[str]:
    """Validate an ADB device serial if supplied."""
    if device_id is None:
        return None
    cleaned = device_id.strip()
    if not cleaned or not DEVICE_SERIAL_PATTERN.fullmatch(cleaned):
        raise ValueError(f"Invalid ADB device serial: {device_id!r}")
    return cleaned


def validate_component_name(component_name: str) -> str:
    """Validate an Android component class name."""
    if not isinstance(component_name, str) or not COMPONENT_PATTERN.fullmatch(component_name.strip()):
        raise ValueError(f"Invalid Android component name: {component_name!r}")
    return component_name.strip()


def validate_safe_file_path(
    file_path: str,
    allowed_extensions: Optional[Sequence[str]] = None,
    must_exist: bool = True,
    max_bytes: Optional[int] = None,
) -> Path:
    """Resolve and validate a local file path without allowing unsafe empty or mismatched targets."""
    if not isinstance(file_path, str) or not file_path.strip():
        raise ValueError("File path must be a non-empty string.")
    if "\x00" in file_path:
        raise ValueError("Null bytes are not permitted in file paths.")
    resolved = Path(file_path).expanduser().resolve()
    if must_exist and not resolved.is_file():
        raise FileNotFoundError(f"File not found: {resolved}")
    if allowed_extensions:
        ext_set = {ext.lower() for ext in allowed_extensions}
        if resolved.suffix.lower() not in ext_set:
            raise ValueError(f"Unsupported file extension {resolved.suffix!r}; expected one of {sorted(ext_set)}")
    if must_exist and max_bytes is not None and resolved.stat().st_size > max_bytes:
        raise ValueError(f"File {resolved.name} exceeds maximum allowed size of {max_bytes} bytes")
    return resolved


def validate_output_path(output_path: str, base_dir: Optional[str] = None) -> Path:
    """Resolve an output path and optionally restrict it within base_dir."""
    if not isinstance(output_path, str) or not output_path.strip() or "\x00" in output_path:
        raise ValueError("Invalid output path.")
    resolved = Path(output_path).expanduser().resolve()
    if base_dir is not None:
        root = Path(base_dir).expanduser().resolve()
        try:
            resolved.relative_to(root)
        except ValueError as exc:
            raise ValueError(f"Path traversal detected outside {root}: {resolved}") from exc
    return resolved


def redact_sensitive_text(text: Optional[str]) -> Optional[str]:
    """Redact common tokens, credentials, JWTs, API keys, and private keys from evidence text."""
    if text is None or not isinstance(text, str):
        return text
    redacted = text
    for pattern, replacement in _SENSITIVE_PATTERNS:
        redacted = pattern.sub(replacement, redacted)
    return redacted


def safe_run_command(
    args: Sequence[str],
    timeout: int = 15,
    input_text: Optional[str] = None,
) -> subprocess.CompletedProcess:
    """Execute a command safely without shell=True and with bounded timeout."""
    if not args or any(not isinstance(a, str) or "\x00" in a for a in args):
        raise ValueError("Command arguments must be non-empty strings without null bytes.")
    return subprocess.run(
        list(args),
        input=input_text,
        capture_output=True,
        text=True,
        encoding="utf-8",
        errors="replace",
        timeout=timeout,
        check=False,
        shell=False,
    )


def redact_findings(findings: Iterable[object]) -> List[object]:
    """Return copies of Finding objects with sensitive strings redacted in evidence and PoC fields."""
    output = []
    for item in findings:
        updates = {}
        for field in ("evidence", "poc_command", "poc_observed", "poc_expected"):
            val = getattr(item, field, None)
            if isinstance(val, str):
                updates[field] = redact_sensitive_text(val)
        repro = getattr(item, "reproduction_sequence", None)
        if isinstance(repro, list):
            updates["reproduction_sequence"] = [redact_sensitive_text(step) for step in repro]
        output.append(item.model_copy(update=updates) if hasattr(item, "model_copy") else item)
    return output


def validate_zip_archive_safety(
    archive_path: str,
    max_entries: int = 25000,
    max_total_uncompressed: int = 1_500_000_000,
    max_ratio: float = 100.0,
) -> List[str]:
    """Validate an APK/ZIP against Zip Slip paths and Zip Bomb expansion ratios."""
    total_size = 0
    safe_names: List[str] = []
    with zipfile.ZipFile(archive_path, "r") as zf:
        infos = zf.infolist()
        if len(infos) > max_entries:
            raise ValueError(f"Archive entry count ({len(infos)}) exceeds safe limit ({max_entries}).")
        for info in infos:
            name = info.filename
            norm = name.replace("\\", "/")
            if norm.startswith("/") or ".." in norm.split("/"):
                raise ValueError(f"Unsafe archive entry path (Zip Slip indicator): {name!r}")
            total_size += info.file_size
            if total_size > max_total_uncompressed:
                raise ValueError(f"Archive total uncompressed size exceeds safe limit ({max_total_uncompressed} bytes).")
            if info.compress_size > 0 and (info.file_size / info.compress_size) > max_ratio and info.file_size > 1_000_000:
                raise ValueError(f"Archive entry {name!r} exceeds safe compression ratio ({max_ratio}x).")
            safe_names.append(name)
    return safe_names


def safe_read_zip_member(zf: zipfile.ZipFile, member_name: str, max_member_bytes: int = 67_108_864) -> bytes:
    """Safely read a bounded ZIP archive member after checking Zip Slip and size."""
    norm = member_name.replace("\\", "/")
    if norm.startswith("/") or ".." in norm.split("/"):
        raise ValueError(f"Unsafe archive member path: {member_name!r}")
    info = zf.getinfo(member_name)
    if info.file_size > max_member_bytes:
        raise ValueError(f"Archive member {member_name!r} exceeds size limit ({max_member_bytes} bytes).")
    return zf.read(member_name)


def safe_parse_xml(xml_text: str) -> ET.Element:
    """Parse XML safely while rejecting DTD/ENTITY declarations (XXE & Billion Laughs protection)."""
    if not isinstance(xml_text, str):
        raise ValueError("XML payload must be text.")
    if re.search(r"<!(?:DOCTYPE|ENTITY)\b", xml_text, re.IGNORECASE):
        raise ValueError("XML DTD/ENTITY declarations are rejected for XXE protection.")
    return ET.fromstring(xml_text)


def compute_evidence_hash_chain(findings: Iterable[object]) -> Tuple[List[object], str]:
    """Compute per-finding SHA-256 evidence hashes chained sequentially for tamper-evidence."""
    prev_hash = "0" * 64
    chained: List[object] = []
    for item in findings:
        payload = "|".join([
            prev_hash,
            str(getattr(item, "check_id", "")),
            str(getattr(item, "status", "")),
            str(getattr(item, "severity", "")),
            str(getattr(item, "affected_component", "") or ""),
            str(getattr(item, "evidence", "") or ""),
        ])
        digest = hashlib.sha256(payload.encode("utf-8", errors="replace")).hexdigest()
        prev_hash = digest
        chained.append(item.model_copy(update={"evidence_hash": digest}) if hasattr(item, "model_copy") else item)
    return chained, prev_hash
