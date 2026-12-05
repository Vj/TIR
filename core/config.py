"""Configuration loader for TIR settings."""
from pathlib import Path
from typing import Any, Dict
import yaml


VERSION = "1.0.0"
VERSION_BANNER = f"TIR – Test, Inspection & Reporting – Version {VERSION}"
DEFAULT_SETTINGS_PATH = Path(__file__).resolve().parents[1] / "config" / "settings.yaml"

_FALLBACK_SETTINGS: Dict[str, Any] = {
    "tool": {"name": "TIR", "version": VERSION, "banner": VERSION_BANNER},
    "limits": {
        "max_apk_bytes": 524_288_000,
        "max_zip_entry_bytes": 67_108_864,
        "max_mitm_flow_bytes": 10_000_000,
        "adb_timeout_seconds": 15,
        "dynamic_duration_seconds": 25,
    },
    "profiles": {
        "quick": {"include_native_strings": False, "include_sbom_cve": True},
        "standard": {"include_native_strings": True, "include_sbom_cve": True},
        "deep": {"include_native_strings": True, "include_sbom_cve": True},
        "regulatory": {"include_native_strings": True, "include_sbom_cve": True},
    },
    "reporting": {"redact_by_default": False, "autoescape_html": True},
}


def load_settings(settings_path: Path = DEFAULT_SETTINGS_PATH) -> Dict[str, Any]:
    """Load config/settings.yaml with safe fallback defaults."""
    try:
        if settings_path.is_file():
            loaded = yaml.safe_load(settings_path.read_text(encoding="utf-8")) or {}
            if isinstance(loaded, dict):
                merged = dict(_FALLBACK_SETTINGS)
                for key, val in loaded.items():
                    if isinstance(val, dict) and isinstance(merged.get(key), dict):
                        merged[key] = {**merged[key], **val}
                    else:
                        merged[key] = val
                return merged
    except (OSError, yaml.YAMLError):
        pass
    return dict(_FALLBACK_SETTINGS)
